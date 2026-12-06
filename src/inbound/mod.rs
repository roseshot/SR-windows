//! Silvroute-owned loopback protocol frontend. Binding happens before worker readiness;
//! the original accepted socket is handed directly to the routed outbound core.

mod http;
mod socks;
mod udp;

use std::{io, sync::Arc};

use shadowsocks::{config::ServerAddr, net::TcpListener};
use shadowsocks_service::{
    config::{LocalConfig, ProtocolType},
    local::{InboundBuild, InboundRun, context::ServiceContext, loadbalancing::PingBalancer},
};

use crate::config::LocalAuth;

pub(crate) fn build(
    config: LocalConfig,
    context: Arc<ServiceContext>,
    balancer: PingBalancer,
    auth: Arc<LocalAuth>,
) -> InboundBuild {
    Box::pin(async move {
        let Some(ServerAddr::SocketAddr(addr)) = config.addr else {
            return Err(io::Error::other(
                "Local proxy requires a numeric listen address",
            ));
        };
        if !addr.ip().is_loopback() {
            return Err(io::Error::other("Local proxy requires a loopback address"));
        }
        let socks = match config.protocol {
            ProtocolType::Socks => true,
            ProtocolType::Http => false,
            _ => return Err(io::Error::other("Unsupported Silvroute inbound protocol")),
        };
        let udp = socks && config.mode.enable_udp();
        let listener = TcpListener::bind_with_opts(&addr, context.accept_opts()).await?;
        let http = http::Proxy::new(context.clone(), balancer.clone(), auth.clone());
        let run: InboundRun = Box::pin(async move {
            loop {
                let (stream, peer) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(_) => {
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                        continue;
                    }
                };
                let context = context.clone();
                let balancer = balancer.clone();
                let auth = auth.clone();
                let http = http.clone();
                drop(tokio::spawn(async move {
                    // The dedicated HTTP listener needs no protocol peek.
                    // On the mixed listener only SOCKS5 has a binary version byte.
                    if socks {
                        let mut first = [0];
                        if stream.peek(&mut first).await.ok() != Some(1) {
                            return;
                        }
                        if first[0] == 5 {
                            let _ = socks::serve(stream, peer, context, balancer, auth, udp).await;
                            return;
                        }
                    }
                    let _ = http.serve(stream, peer).await;
                }));
            }
        });
        Ok(run)
    })
}
