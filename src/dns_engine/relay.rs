//! Loopback DNS relay: select one source, validate the transaction, never cross egress.
use super::{
    candidates::{correlated_response, dns_query, lookup_local_message},
    stream_query,
};
use crate::{inbound::ListenerRun, outbound::Outbound};
use hickory_resolver::proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, RecordType},
};
use shadowsocks::{config::ServerAddr, relay::Address};
use shadowsocks_service::{
    config::LocalConfig,
    local::{
        dns::NameServerAddr,
        net::{AutoProxyClientStream, UdpAssociationManager, UdpInboundWrite},
    },
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::mpsc,
};

// DNS-over-TCP uses the protocol's 16-bit length prefix. Let socket
// backpressure govern writes; the owning generation cancels its tasks.
async fn write_tcp_response<W: AsyncWrite + Unpin>(
    stream: &mut W,
    response: &[u8],
) -> io::Result<()> {
    let len = u16::try_from(response.len()).map_err(io::Error::other)?;
    stream.write_u16(len).await?;
    stream.write_all(response).await
}

pub(crate) struct Relay {
    outbound: Arc<Outbound>,
    direct: SocketAddr,
    remote: Address,
}
#[derive(Clone)]
struct Reply(mpsc::Sender<(Address, Vec<u8>)>);
impl UdpInboundWrite for Reply {
    async fn send_to(&self, _: SocketAddr, remote: &Address, data: &[u8]) -> io::Result<()> {
        self.0
            .try_send((remote.clone(), data.to_vec()))
            .map_err(io::Error::other)
    }
}
impl Relay {
    fn proxy(&self, query: &Query) -> bool {
        let host = query.name().to_ascii();
        if self.outbound.proxy.servers().any(|server| matches!(server.server_config().addr(), ServerAddr::DomainName(name, _) if name.trim_end_matches('.').eq_ignore_ascii_case(host.trim_end_matches('.')))) {
            return false;
        }
        if query.query_class() != DNSClass::IN || query.query_type() == RecordType::PTR {
            return !self.outbound.engine.default_decision().is_direct();
        }
        self.outbound.engine.dns_proxy(&host)
    }
    async fn remote_query(&self, query: &Query) -> io::Result<Message> {
        let request = dns_query(query, self.outbound.engine.dns_ecs().proxy);
        let id = request.metadata.id;
        let udp = tokio::time::timeout(Duration::from_millis(500), async {
            let bytes = request.to_vec().ok()?;
            let (tx, mut rx) = mpsc::channel(1);
            let peer = SocketAddr::from(([127, 0, 0, 1], 0));
            // No extra socket or relay process. The official manager owns the
            // encrypted session and replay-window validation.
            let (mut manager, _, _keepalive) = UdpAssociationManager::new(
                self.outbound.context.clone(),
                Reply(tx),
                None,
                None,
                self.outbound.proxy.clone(),
            );
            manager
                .send_to(peer, self.remote.clone(), &bytes)
                .await
                .ok()?;
            let (source, response) = rx.recv().await?;
            if source != self.remote {
                return None;
            }
            correlated_response(Message::from_vec(&response).ok()?, query, id).ok()
        })
        .await
        .ok()
        .flatten();
        if let Some(response) = udp {
            return Ok(response);
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            let server = self.outbound.proxy.best_tcp_server();
            let mut stream = AutoProxyClientStream::connect_proxied_with_opts(
                self.outbound.context.clone(),
                &server,
                self.remote.clone(),
                server.connect_opts_ref(),
            )
            .await?;
            let response = stream_query(&mut stream, &request).await?;
            correlated_response(response, query, id)
                .map_err(|failure| io::Error::other(format!("Remote DNS: {failure:?}")))
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Remote DNS timeout"))?
    }
    async fn resolve(&self, request: Message) -> Message {
        let mut response = Message::response(request.id, request.op_code);
        response.metadata.recursion_desired = request.metadata.recursion_desired;
        response.metadata.recursion_available = true;
        if request.message_type != MessageType::Query
            || request.op_code != OpCode::Query
            || !request.metadata.recursion_desired
            || request.queries.len() != 1
        {
            response.metadata.response_code = ResponseCode::NotImp;
            return response;
        }
        let query = &request.queries[0];
        let proxy = self.proxy(query);
        self.outbound.engine.observe_dns_source(proxy);
        let result = if proxy {
            self.remote_query(query).await
        } else {
            lookup_local_message(
                self.outbound.context.connect_opts_ref(),
                self.direct,
                query,
                self.outbound.engine.dns_ecs().direct,
            )
            .await
            .map_err(|failure| io::Error::other(format!("Direct DNS: {failure:?}")))
        };
        match result {
            Ok(mut result) => {
                self.outbound.engine.record_dns(query, &result, proxy).await;
                result.metadata.id = request.id;
                result
            }
            Err(_) => {
                response.add_query(query.clone());
                response.metadata.response_code = ResponseCode::ServFail;
                response
            }
        }
    }
    pub(crate) async fn udp(&self, bytes: &[u8], transport_limit: usize) -> io::Result<Vec<u8>> {
        let request = Message::from_vec(bytes).map_err(io::Error::other)?;
        let limit = request
            .edns
            .as_ref()
            .map_or(512, |edns| usize::from(edns.max_payload()))
            .max(512)
            .min(transport_limit);
        let response = self.resolve(request).await;
        let bytes = response.to_vec().map_err(io::Error::other)?;
        if bytes.len() <= limit {
            return Ok(bytes);
        }
        let mut truncated = Message::response(response.id, response.op_code);
        truncated.metadata = response.metadata;
        truncated.metadata.truncation = true;
        for query in response.queries {
            truncated.add_query(query);
        }
        let bytes = truncated.to_vec().map_err(io::Error::other)?;
        if bytes.len() > limit {
            return Err(io::Error::other(
                "Truncated DNS reply exceeds transport MTU",
            ));
        }
        Ok(bytes)
    }

    pub(crate) async fn tcp<S: tokio::io::AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut stream: S,
    ) -> io::Result<()> {
        loop {
            let length =
                match tokio::time::timeout(Duration::from_secs(30), stream.read_u16()).await {
                    Ok(Ok(length)) => length,
                    _ => return Ok(()),
                };
            let mut bytes = vec![0; usize::from(length)];
            tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut bytes))
                .await
                .map_err(io::Error::other)??;
            let request = Message::from_vec(&bytes).map_err(io::Error::other)?;
            let response = self
                .resolve(request)
                .await
                .to_vec()
                .map_err(io::Error::other)?;
            write_tcp_response(&mut stream, &response).await?;
        }
    }
}
pub(crate) async fn bind(
    config: LocalConfig,
    outbound: Arc<Outbound>,
) -> io::Result<(ListenerRun, Arc<Relay>)> {
    let (
        Some(ServerAddr::SocketAddr(addr)),
        Some(NameServerAddr::SocketAddr(direct)),
        Some(remote),
    ) = (config.addr, config.local_dns_addr, config.remote_dns_addr)
    else {
        return Err(io::Error::other("Invalid native DNS listener"));
    };
    if !addr.ip().is_loopback() {
        return Err(io::Error::other("DNS listener must be loopback"));
    }
    let relay = Arc::new(Relay {
        outbound,
        direct,
        remote,
    });
    let tcp = TcpListener::bind(addr).await?;
    let udp = Arc::new(UdpSocket::bind(tcp.local_addr()?).await?);
    let shared = relay.clone();
    let run: ListenerRun = Box::pin(async move {
        let mut buffer = vec![0u8; 65535];
        loop {
            tokio::select! {
                accepted = tcp.accept() => {
                    let (stream, _) = match accepted {
                        Ok(connection) => connection,
                        Err(error) if error.kind() == io::ErrorKind::ConnectionAborted => continue,
                        Err(error) => return Err(error),
                    };
                    let relay = relay.clone();
                    drop(tokio::spawn(async move { let _ = relay.tcp(stream).await; }));
                }
                received = udp.recv_from(&mut buffer) => {
                    let (length, peer) = match received {
                        Ok(packet) => packet,
                        // A local UDP client may close its socket before the reply.
                        // An ICMP port-unreachable notification is not a listener failure.
                        Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused) => continue,
                        Err(error) => return Err(error),
                    };
                    let bytes = buffer[..length].to_vec();
                    let relay = relay.clone();
                    let socket = udp.clone();
                    drop(tokio::spawn(async move {
                        if let Ok(response) = relay.udp(&bytes, 65507).await {
                            let _ = socket.send_to(&response, peer).await;
                        }
                    }));
                }
            }
        }
    });
    Ok((run, shared))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dns_tcp_response_preserves_wire_framing() {
        let (mut reader, mut writer) = tokio::io::duplex(32);
        write_tcp_response(&mut writer, b"answer").await.unwrap();
        assert_eq!(reader.read_u16().await.unwrap(), 6);
        let mut bytes = [0; 6];
        reader.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"answer");
    }

    #[tokio::test]
    async fn dns_tcp_response_resumes_after_backpressure() {
        let (mut reader, mut writer) = tokio::io::duplex(2);
        let write = write_tcp_response(&mut writer, b"answer");
        let read = async {
            tokio::task::yield_now().await;
            assert_eq!(reader.read_u16().await.unwrap(), 6);
            let mut bytes = [0; 6];
            reader.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"answer");
        };
        let (result, ()) = tokio::join!(write, read);
        result.unwrap();
    }
}
