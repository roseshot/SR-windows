//! HTTP/1.x proxy semantics owned by Silvroute; Hyper handles message framing and
//! upgrades. Use the native outbound HTTP pool and routed TCP tunnel.

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use crate::outbound::{Outbound, Tunnel, http::Client};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, combinators::BoxBody};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Uri, Version,
    body::Incoming,
    header::{self, HeaderValue},
    http::uri::{Authority, Scheme},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use shadowsocks::relay::socks5::Address;
use tokio::net::TcpStream;

use crate::config::LocalAuth;

type Body = BoxBody<Bytes, hyper::Error>;

#[derive(Clone)]
pub(super) struct Proxy {
    outbound: Arc<Outbound>,
    auth: Arc<LocalAuth>,
    http: Client,
    https: Client,
}

impl Proxy {
    pub(super) fn new(outbound: Arc<Outbound>, auth: Arc<LocalAuth>) -> Self {
        Self {
            outbound,
            auth,
            http: Client::new(),
            https: Client::new(),
        }
    }

    pub(super) async fn serve(self, stream: TcpStream) -> hyper::Result<()> {
        http1::Builder::new()
            .keep_alive(true)
            .title_case_headers(true)
            .preserve_header_case(true)
            .serve_connection(
                TokioIo::new(stream),
                service_fn(move |request| self.clone().request(request)),
            )
            .with_upgrades()
            .await
    }

    async fn request(self, mut request: Request<Incoming>) -> hyper::Result<Response<Body>> {
        if self.auth.required() && !authorized(request.headers(), &self.auth) {
            let mut response = empty(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
            response.headers_mut().insert(
                header::PROXY_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"Silvroute\", charset=\"UTF-8\""),
            );
            return Ok(response);
        }
        // Never forward local proxy credentials, including in no-auth mode.
        request.headers_mut().remove(header::PROXY_AUTHORIZATION);
        if request.method() == Method::CONNECT {
            if request.uri().scheme().is_some() || request.uri().path_and_query().is_some() {
                return Ok(empty(StatusCode::BAD_REQUEST));
            }
            let Some(target) = request
                .uri()
                .authority()
                .and_then(|authority| address(authority, None))
            else {
                return Ok(empty(StatusCode::BAD_REQUEST));
            };
            let tunnel = match Tunnel::connect(&self.outbound, target).await {
                Ok(tunnel) => tunnel,
                Err(_) => return Ok(empty(StatusCode::BAD_GATEWAY)),
            };
            drop(tokio::spawn(async move {
                if let Ok(stream) = hyper::upgrade::on(request).await {
                    let _ = tunnel.relay(TokioIo::new(stream)).await;
                }
            }));
            return Ok(empty(StatusCode::OK));
        }

        let Some(uri) = absolute_uri(&request) else {
            return Ok(empty(StatusCode::BAD_REQUEST));
        };
        let authority = uri.authority().expect("validated authority");
        let Ok(host) = HeaderValue::from_str(authority.as_str()) else {
            return Ok(empty(StatusCode::BAD_REQUEST));
        };
        let default_port = if uri.scheme_str() == Some("https") {
            443
        } else {
            80
        };
        let Some(target) = address(authority, Some(default_port)) else {
            return Ok(empty(StatusCode::BAD_REQUEST));
        };
        let client = if uri.scheme_str() == Some("https") {
            self.https
        } else {
            self.http
        };
        let version = request.version();
        *request.uri_mut() = uri;
        strip_hop_headers(request.headers_mut());
        // RFC 9112: an absolute-form request's authority overrides Host.
        request.headers_mut().insert(header::HOST, host);
        request.headers_mut().append(header::VIA, via(version));
        match client.send_request(&self.outbound, target, request).await {
            Ok(mut response) => {
                let received = response.version();
                strip_hop_headers(response.headers_mut());
                response.headers_mut().append(header::VIA, via(received));
                *response.version_mut() = version;
                Ok(response.map(BodyExt::boxed))
            }
            Err(_) => Ok(empty(StatusCode::BAD_GATEWAY)),
        }
    }
}

fn via(version: Version) -> HeaderValue {
    HeaderValue::from_static(match version {
        Version::HTTP_10 => "1.0 silvroute",
        Version::HTTP_2 => "2 silvroute",
        _ => "1.1 silvroute",
    })
}

fn empty(status: StatusCode) -> Response<Body> {
    let body = Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
}

fn authorized(headers: &HeaderMap, auth: &LocalAuth) -> bool {
    let mut values = headers.get_all(header::PROXY_AUTHORIZATION).iter();
    let Some(value) = values.next().and_then(|value| value.to_str().ok()) else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Some((scheme, token)) = value.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return false;
    }
    let Ok(decoded) = STANDARD.decode(token.trim_start_matches(' ')) else {
        return false;
    };
    let Some(separator) = decoded.iter().position(|byte| *byte == b':') else {
        return false;
    };
    auth.matches(&decoded[..separator], &decoded[separator + 1..])
}

fn address(authority: &Authority, default_port: Option<u16>) -> Option<Address> {
    if authority.as_str().contains('@') {
        return None;
    }
    let port = match authority.port_u16() {
        Some(port) => port,
        None if authority.as_str() == authority.host() => default_port?,
        None => return None,
    };
    if port == 0 {
        return None;
    }
    let host = authority.host();
    let literal = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = literal.parse::<IpAddr>() {
        return Some(Address::SocketAddress(SocketAddr::new(ip, port)));
    }
    if host.is_empty() || host.len() > u8::MAX as usize || host.contains(['[', ']', ':']) {
        return None;
    }
    Some(Address::DomainNameAddress(host.to_owned(), port))
}

fn absolute_uri(request: &Request<Incoming>) -> Option<Uri> {
    let mut parts = request.uri().clone().into_parts();
    if parts.scheme.is_none() {
        parts.scheme = Some(Scheme::HTTP);
    }
    let default = match parts.scheme.as_ref()?.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    if parts.authority.is_none() {
        let mut values = request.headers().get_all(header::HOST).iter();
        parts.authority = Some(values.next()?.to_str().ok()?.parse().ok()?);
        if values.next().is_some() {
            return None;
        }
    }
    address(parts.authority.as_ref()?, Some(default))?;
    Uri::from_parts(parts).ok()
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    let mut nominated = Vec::new();
    for name in ["connection", "proxy-connection"] {
        for value in headers.get_all(name) {
            if let Ok(value) = value.to_str() {
                nominated.extend(value.split(',').filter_map(|part| {
                    header::HeaderName::from_bytes(part.trim().as_bytes()).ok()
                }));
            }
        }
    }
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authorization",
        "proxy-authenticate",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Secret, fixture_secret};

    #[test]
    fn basic_scheme_is_case_insensitive_and_rejects_duplicates() {
        let auth = LocalAuth {
            username: "user".into(),
            password: Secret(format!("{}:{}", fixture_secret(), fixture_secret())),
        };
        let encoded = STANDARD.encode(format!("{}:{}", auth.username, auth.password.0));
        let mut headers = HeaderMap::new();
        headers.insert(
            header::PROXY_AUTHORIZATION,
            HeaderValue::from_str(&format!("bAsIc {encoded}")).unwrap(),
        );
        assert!(authorized(&headers, &auth));
        headers.append(
            header::PROXY_AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {encoded}")).unwrap(),
        );
        assert!(!authorized(&headers, &auth));
    }

    #[test]
    fn connect_authority_requires_explicit_valid_port() {
        for bad in [
            "example.com",
            "example.com:0",
            "example.com:65536",
            "user@example.com:443",
        ] {
            assert!(
                bad.parse::<Authority>()
                    .ok()
                    .and_then(|value| address(&value, None))
                    .is_none()
            );
        }
        assert_eq!(
            address(&"[::1]:443".parse().unwrap(), None),
            Some(Address::SocketAddress("[::1]:443".parse().unwrap()))
        );
    }

    #[test]
    fn connection_nominated_headers_and_proxy_credentials_are_removed() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("X-Private, close"),
        );
        headers.insert("x-private", HeaderValue::from_static("secret"));
        headers.insert(
            header::PROXY_AUTHORIZATION,
            HeaderValue::from_static("Basic dXNlcjpwOmFzcw=="),
        );
        headers.insert(header::HOST, HeaderValue::from_static("example.com"));
        strip_hop_headers(&mut headers);
        assert_eq!(headers.len(), 1);
        assert!(headers.contains_key(header::HOST));
    }
}
