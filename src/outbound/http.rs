//! Native HTTP connection pool. Hyper handles framing; upstream handles TLS.
use super::{Outbound, Tunnel};
use crate::routing_engine::RoutePlan;
use hyper::{
    Request, Response, Uri, Version,
    body::Incoming,
    client::conn::{TrySendError, http1, http2},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use lru_time_cache::LruCache;
use shadowsocks::relay::Address;
use shadowsocks_service::net::http_stream::ProxyHttpStream;
use std::{io, sync::Arc, time::Duration};
use tokio::sync::Mutex;

type SendError = Box<TrySendError<Request<Incoming>>>;

enum Sender {
    H1(http1::SendRequest<Incoming>),
    H2(http2::SendRequest<Incoming>),
}
impl Sender {
    fn is_ready(&self) -> bool {
        match self {
            Self::H1(s) => s.is_ready(),
            Self::H2(s) => s.is_ready(),
        }
    }
    async fn ready(&mut self) -> Result<(), hyper::Error> {
        match self {
            Self::H1(s) => s.ready().await,
            Self::H2(s) => s.ready().await,
        }
    }
    async fn send(
        &mut self,
        mut request: Request<Incoming>,
    ) -> Result<Response<Incoming>, SendError> {
        match self {
            Self::H1(sender) => {
                let path = request
                    .uri()
                    .path_and_query()
                    .map_or("/", |path| path.as_str());
                *request.uri_mut() = path.parse::<Uri>().expect("validated origin-form path");
                if !matches!(request.version(), Version::HTTP_10 | Version::HTTP_11) {
                    *request.version_mut() = Version::HTTP_11;
                }
                sender.try_send_request(request).await.map_err(Box::new)
            }
            Self::H2(sender) => {
                *request.version_mut() = Version::HTTP_2;
                sender.try_send_request(request).await.map_err(Box::new)
            }
        }
    }
}

// A pooled transport is valid only for the current egress and target plan.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct PoolKey {
    original: Address,
    direct: bool,
    targets: Vec<Address>,
}

impl PoolKey {
    fn new(original: Address, plan: &RoutePlan) -> Self {
        Self {
            original,
            direct: plan.decision.is_direct(),
            targets: plan.targets.clone(),
        }
    }
}

#[derive(Clone)]
pub(crate) struct Client {
    pool: Arc<Mutex<LruCache<PoolKey, Sender>>>,
}
impl Client {
    pub(crate) fn new() -> Self {
        Self {
            pool: Arc::new(Mutex::new(LruCache::with_expiry_duration_and_capacity(
                Duration::from_secs(20),
                256,
            ))),
        }
    }
    async fn connect(
        outbound: &Outbound,
        target: Address,
        plan: RoutePlan,
        https: bool,
    ) -> io::Result<Sender> {
        let host = match &target {
            Address::DomainNameAddress(host, _) => host.clone(),
            Address::SocketAddress(addr) => addr.ip().to_string(),
        };
        let transport = Tunnel::connect_plan(outbound, target, plan)
            .await?
            .into_stream();
        let stream = if https {
            ProxyHttpStream::connect_https(transport, &host).await?
        } else {
            ProxyHttpStream::connect_http(transport)
        };
        if stream.negotiated_http2() {
            let (sender, connection) = http2::Builder::new(TokioExecutor::new())
                .handshake(TokioIo::new(stream))
                .await
                .map_err(io::Error::other)?;
            drop(tokio::spawn(async move {
                let _ = connection.await;
            }));
            Ok(Sender::H2(sender))
        } else {
            let (sender, connection) = http1::Builder::new()
                .preserve_header_case(true)
                .title_case_headers(true)
                .handshake(TokioIo::new(stream))
                .await
                .map_err(io::Error::other)?;
            drop(tokio::spawn(async move {
                let _ = connection.await;
            }));
            Ok(Sender::H1(sender))
        }
    }
    pub(crate) async fn send_request(
        &self,
        outbound: &Outbound,
        target: Address,
        mut request: Request<Incoming>,
    ) -> io::Result<Response<Incoming>> {
        let https = request.uri().scheme_str() == Some("https");
        let uri = request.uri().clone();
        let version = request.version();
        let plan = Tunnel::plan(outbound, &target).await?;
        let key = PoolKey::new(target.clone(), &plan);
        let cached = self.pool.lock().await.remove(&key).filter(Sender::is_ready);
        let (mut sender, response) = if let Some(mut sender) = cached {
            match sender.send(request).await {
                Ok(response) => (sender, response),
                Err(mut error) => {
                    // Hyper returns the original request only if it was not started.
                    request = error.take_message().ok_or_else(|| {
                        io::Error::other("Origin connection failed after request start")
                    })?;
                    *request.uri_mut() = uri;
                    *request.version_mut() = version;
                    let mut sender = Self::connect(outbound, target, plan, https).await?;
                    let response = sender
                        .send(request)
                        .await
                        .map_err(|error| io::Error::other((*error).into_error()))?;
                    (sender, response)
                }
            }
        } else {
            let mut sender = Self::connect(outbound, target, plan, https).await?;
            let response = sender
                .send(request)
                .await
                .map_err(|error| io::Error::other((*error).into_error()))?;
            (sender, response)
        };
        let pool = self.pool.clone();
        drop(tokio::spawn(async move {
            if sender.ready().await.is_ok() {
                pool.lock().await.insert(key, sender);
            }
        }));
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route_policy::{DecisionReason, RouteDecision};

    #[test]
    fn pool_identity_tracks_egress_and_resolved_destination() {
        let name = Address::DomainNameAddress("origin.invalid".into(), 80);
        let first = Address::SocketAddress("1.2.3.4:80".parse().unwrap());
        let second = Address::SocketAddress("1.2.3.5:80".parse().unwrap());
        let mut plan = RoutePlan {
            decision: RouteDecision::from_proxy(false, DecisionReason::ExplicitRule),
            targets: vec![first.clone()],
            epoch: 0,
        };
        let original = PoolKey::new(name.clone(), &plan);
        let mut cache = LruCache::with_expiry_duration(Duration::from_secs(20));
        cache.insert(original.clone(), 1u8);
        assert_eq!(original, PoolKey::new(name.clone(), &plan));
        plan.decision = RouteDecision::from_proxy(true, DecisionReason::Cname);
        let proxied = PoolKey::new(name.clone(), &plan);
        assert_ne!(original, proxied);
        assert_eq!(cache.remove(&proxied), None);
        cache.insert(proxied.clone(), 2);
        assert_eq!(cache.remove(&proxied), Some(2));
        plan.decision = RouteDecision::from_proxy(false, DecisionReason::ExplicitRule);
        plan.targets = vec![second];
        assert_ne!(original, PoolKey::new(name.clone(), &plan));
        plan.targets = vec![first];
        assert_eq!(original, PoolKey::new(name.clone(), &plan));
        assert_eq!(cache.remove(&original), Some(1));
        let other = Address::DomainNameAddress("other.invalid".into(), 80);
        assert_ne!(original, PoolKey::new(other, &plan));
    }
}
