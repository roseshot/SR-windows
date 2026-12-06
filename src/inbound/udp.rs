//! One UDP relay per SOCKS5 control connection, with or without credentials.
//! No global peer registry, shared unauthenticated listener or detached relay.

use std::{
    io::{self, Cursor},
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use bytes::{BufMut, BytesMut};
use shadowsocks::relay::{
    socks5::{Address, Reply, UdpAssociateHeader},
    udprelay::MAXIMUM_UDP_PAYLOAD_SIZE,
};
use shadowsocks_service::local::{
    context::ServiceContext,
    net::{UdpAssociationManager, UdpInboundWrite},
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpStream, UdpSocket},
    time,
};

use super::socks::reply;
use crate::outbound::Outbound;
use lru_time_cache::LruCache;

#[derive(Clone)]
struct Writer(Arc<UdpSocket>);

impl UdpInboundWrite for Writer {
    async fn send_to(&self, peer: SocketAddr, remote: &Address, data: &[u8]) -> io::Result<()> {
        let address = match remote {
            Address::SocketAddress(SocketAddr::V6(address)) => {
                match address.ip().to_ipv4_mapped() {
                    Some(ip) => Address::SocketAddress(SocketAddr::new(ip.into(), address.port())),
                    None => remote.clone(),
                }
            }
            _ => remote.clone(),
        };
        let header = UdpAssociateHeader::new(0, address);
        let mut packet = BytesMut::with_capacity(header.serialized_len() + data.len());
        header.write_to_buf(&mut packet);
        packet.put_slice(data);
        self.0.send_to(&packet, peer).await.map(|_| ())
    }
}

struct Peer {
    ip: IpAddr,
    port: u16,
}

impl Peer {
    fn accepts(&self, address: SocketAddr) -> bool {
        self.ip == address.ip() && (self.port == 0 || self.port == address.port())
    }

    fn pin(&mut self, address: SocketAddr) {
        self.port = address.port();
    }
}

async fn bind(context: &ServiceContext, local: SocketAddr) -> io::Result<UdpSocket> {
    let addr = SocketAddr::new(local.ip(), 0);
    let first: UdpSocket =
        shadowsocks::net::UdpSocket::listen_with_opts(&addr, context.accept_opts())
            .await?
            .into();
    if first.local_addr()?.port() == local.port() {
        // TCP and UDP port namespaces are separate. Keep the first bound
        // while choosing a genuinely private relay endpoint.
        Ok(
            shadowsocks::net::UdpSocket::listen_with_opts(&addr, context.accept_opts())
                .await?
                .into(),
        )
    } else {
        Ok(first)
    }
}

pub(super) async fn associate(
    mut control: TcpStream,
    peer: SocketAddr,
    requested: Address,
    outbound: Arc<Outbound>,
) -> io::Result<()> {
    let local = control.local_addr()?;
    let failure = SocketAddr::new(local.ip(), 0);
    let port = match requested {
        Address::SocketAddress(addr) if addr.ip().is_unspecified() || addr.ip() == peer.ip() => {
            addr.port()
        }
        // The request is a source hint, never permission to send from an IP
        // other than the TCP peer. Domain hints need no outbound DNS lookup.
        Address::DomainNameAddress(_, port) => port,
        _ => return reply(&mut control, Reply::ConnectionNotAllowed, failure).await,
    };
    let socket = match bind(&outbound.context, local).await {
        Ok(socket) => Arc::new(socket),
        Err(_) => return reply(&mut control, Reply::GeneralFailure, failure).await,
    };
    reply(&mut control, Reply::Succeeded, socket.local_addr()?).await?;
    let (mut proxied, interval, mut proxy_keepalive) = UdpAssociationManager::new(
        outbound.context.clone(),
        Writer(socket.clone()),
        None,
        None,
        outbound.proxy.clone(),
    );
    let (mut direct, _, mut direct_keepalive) = UdpAssociationManager::new(
        outbound.context.clone(),
        Writer(socket.clone()),
        None,
        None,
        outbound.direct.clone(),
    );
    let mut pins = LruCache::<Address, (bool, Address)>::with_expiry_duration(interval);
    let mut timer = time::interval(interval);
    let mut expected = Peer {
        ip: peer.ip(),
        port,
    };
    let mut buffer = vec![0; MAXIMUM_UDP_PAYLOAD_SIZE];
    let mut control_byte = [0];
    loop {
        tokio::select! {
            biased;
            result = control.read(&mut control_byte) => {
                // A SOCKS5 UDP control stream has no further commands.
                return result.map(|_| ());
            }
            _ = timer.tick() => {
                proxied.cleanup_expired().await;
                direct.cleanup_expired().await;
                pins.iter();
            }
            source = proxy_keepalive.recv() => { if let Some(source) = source { proxied.keep_alive(&source).await; } }
            source = direct_keepalive.recv() => { if let Some(source) = source { direct.keep_alive(&source).await; } }
            result = socket.recv_from(&mut buffer) => {
                let (length, source) = result?;
                if !expected.accepts(source) || length < 3 || buffer[..3] != [0, 0, 0] {
                    continue;
                }
                let mut cursor = Cursor::new(&buffer[..length]);
                let Ok(header) = UdpAssociateHeader::read_from(&mut cursor).await else {
                    continue;
                };
                expected.pin(source);
                let payload = &buffer[cursor.position() as usize..length];
                let (bypass, destination) = if let Some(pin) = pins.get(&header.address) { pin.clone() } else {
                    let Ok(plan) = outbound.engine.plan(&header.address, false, outbound.context.connect_opts_ref()).await else { continue; };
                    let Some(target) = plan.targets.into_iter().next() else { continue; };
                    let pin = (plan.decision.is_direct(), target);
                    pins.insert(header.address.clone(), pin.clone());
                    pin
                };
                outbound.engine.observe_quic(&header.address, bypass, payload);
                if bypass { let _ = direct.send_to(source, destination, payload).await; } else { let _ = proxied.send_to(source, destination, payload).await; }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_port_pins_only_the_expected_ip() {
        let mut peer = Peer {
            ip: "127.0.0.1".parse().unwrap(),
            port: 0,
        };
        let first = "127.0.0.1:10001".parse().unwrap();
        let other = "127.0.0.1:10002".parse().unwrap();
        assert!(peer.accepts(first));
        assert!(peer.accepts(other));
        assert!(!peer.accepts("127.0.0.2:10001".parse().unwrap()));
        peer.pin(first);
        assert!(peer.accepts(first));
        assert!(!peer.accepts(other));
    }
}
