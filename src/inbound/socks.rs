//! SOCKS5 negotiation and command handling. Wire address/response codecs
//! come from shadowsocks; the listener and state machine belong to Silvroute.

use std::{io, net::SocketAddr, sync::Arc};

use shadowsocks::relay::socks5::{
    Address, HandshakeRequest, HandshakeResponse, PasswdAuthRequest, PasswdAuthResponse, Reply,
    TcpResponseHeader,
};
use shadowsocks_service::local::{
    adaptive::OutboundTunnel, context::ServiceContext, loadbalancing::PingBalancer,
};
use tokio::{io::AsyncReadExt, net::TcpStream};

use crate::config::LocalAuth;

async fn authenticate(stream: &mut TcpStream, auth: &LocalAuth) -> io::Result<bool> {
    let request = HandshakeRequest::read_from(stream).await?;
    let method = if auth.required() { 2 } else { 0 };
    if !request.methods.contains(&method) {
        HandshakeResponse::new(255).write_to(stream).await?;
        return Ok(false);
    }
    HandshakeResponse::new(method).write_to(stream).await?;
    if method == 0 {
        return Ok(true);
    }
    let valid = match PasswdAuthRequest::read_from(stream).await {
        Ok(request) => auth.matches(&request.uname, &request.passwd),
        Err(_) => false,
    };
    PasswdAuthResponse::new(if valid { 0 } else { 1 })
        .write_to(stream)
        .await?;
    Ok(valid)
}

pub(super) async fn reply(
    stream: &mut TcpStream,
    status: Reply,
    address: SocketAddr,
) -> io::Result<()> {
    TcpResponseHeader::new(status, Address::SocketAddress(address))
        .write_to(stream)
        .await
}

pub(super) async fn serve(
    mut stream: TcpStream,
    peer: SocketAddr,
    context: Arc<ServiceContext>,
    balancer: PingBalancer,
    auth: Arc<LocalAuth>,
    udp: bool,
) -> io::Result<()> {
    if !authenticate(&mut stream, &auth).await? {
        return Ok(());
    }
    let failure = SocketAddr::new(stream.local_addr()?.ip(), 0);
    let mut header = [0; 3];
    stream.read_exact(&mut header).await?;
    if header[0] != 5 || header[2] != 0 {
        return reply(&mut stream, Reply::GeneralFailure, failure).await;
    }
    let target = match Address::read_from(&mut stream).await {
        Ok(address) => address,
        Err(error) => return reply(&mut stream, error.as_reply(), failure).await,
    };
    match header[1] {
        1 => {
            let tunnel = match OutboundTunnel::connect(context, &balancer, target).await {
                Ok(tunnel) => tunnel,
                Err(error) => {
                    let status = match error.kind() {
                        io::ErrorKind::ConnectionRefused => Reply::ConnectionRefused,
                        io::ErrorKind::ConnectionAborted => Reply::HostUnreachable,
                        _ => Reply::NetworkUnreachable,
                    };
                    return reply(&mut stream, status, failure).await;
                }
            };
            reply(&mut stream, Reply::Succeeded, tunnel.local_addr()?).await?;
            tunnel.relay(stream, peer).await
        }
        3 if udp => super::udp::associate(stream, peer, target, context, balancer).await,
        _ => reply(&mut stream, Reply::CommandNotSupported, failure).await,
    }
}
