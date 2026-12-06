//! Official Shadowsocks transport, explicitly driven by Silvroute's routing plans.
pub(crate) mod http;
mod tcp;
pub(crate) use tcp::Tunnel;

use crate::{
    dns_engine::{BootstrapResolver, DnsEcs},
    route_policy::AdaptiveRouter,
    routing_engine::Engine,
};
use shadowsocks::{
    config::Mode,
    dns_resolver::DnsResolver,
    net::{AcceptOpts, ConnectOpts},
};
use shadowsocks_service::{
    config::{Config, DnsConfig},
    local::{
        context::ServiceContext,
        dns::NameServerAddr,
        loadbalancing::{PingBalancer, PingBalancerBuilder},
    },
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};

pub(crate) struct Outbound {
    pub(crate) context: Arc<ServiceContext>,
    pub(crate) proxy: PingBalancer,
    pub(crate) direct: PingBalancer,
    pub(crate) engine: Engine,
    #[cfg(target_os = "linux")]
    pub(crate) fwmark: Option<u32>,
}

impl Outbound {
    pub(crate) async fn new(
        config: &mut Config,
        router: Option<Arc<dyn AdaptiveRouter>>,
        ecs: DnsEcs,
    ) -> io::Result<Arc<Self>> {
        let DnsConfig::LocalDns(NameServerAddr::SocketAddr(endpoint)) = &config.dns else {
            return Err(io::Error::other("Missing numeric bootstrap DNS endpoint"));
        };
        let mut context = ServiceContext::new();
        let mut connect = ConnectOpts {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            fwmark: config.outbound_fwmark,
            #[cfg(target_os = "freebsd")]
            user_cookie: config.outbound_user_cookie,
            #[cfg(target_os = "android")]
            vpn_protect_path: config.outbound_vpn_protect_path.clone(),
            bind_interface: config.outbound_bind_interface.clone(),
            bind_local_addr: config.outbound_bind_addr.map(|ip| SocketAddr::new(ip, 0)),
            ..Default::default()
        };
        connect.tcp.send_buffer_size = config.outbound_send_buffer_size;
        connect.tcp.recv_buffer_size = config.outbound_recv_buffer_size;
        connect.tcp.nodelay = config.no_delay;
        connect.tcp.fastopen = config.fast_open;
        connect.tcp.keepalive = config.keep_alive.or(Some(Duration::from_secs(15)));
        connect.tcp.mptcp = config.mptcp;
        connect.udp.mtu = config.udp_mtu;
        connect.udp.allow_fragmentation = config.outbound_udp_allow_fragmentation;
        context.set_connect_opts(connect.clone());
        let mut accept = AcceptOpts {
            ipv6_only: config.ipv6_only,
            ..Default::default()
        };
        accept.tcp.send_buffer_size = config.inbound_send_buffer_size;
        accept.tcp.recv_buffer_size = config.inbound_recv_buffer_size;
        accept.tcp.nodelay = config.no_delay;
        accept.tcp.fastopen = config.fast_open;
        accept.tcp.keepalive = config.keep_alive.or(Some(Duration::from_secs(15)));
        accept.tcp.mptcp = config.mptcp;
        accept.udp.mtu = config.udp_mtu;
        accept.udp.allow_fragmentation = config.inbound_udp_allow_fragmentation;
        context.set_accept_opts(accept);
        context.set_dns_resolver(Arc::new(DnsResolver::custom_resolver(BootstrapResolver {
            endpoint: *endpoint,
            opts: connect,
            ecs: ecs.direct,
            ipv6_first: config.ipv6_first,
        })));
        context.set_ipv6_first(config.ipv6_first);
        context.set_security_config(&config.security);
        context.set_outbound_proxies(std::mem::take(&mut config.outbound_proxy));
        // No ACL in either transport context. The native engine is the sole policy owner.
        let context = Arc::new(context);
        let mut builder = PingBalancerBuilder::new(context.clone(), Mode::TcpAndUdp);
        if let Some(rtt) = config.balancer.max_server_rtt {
            builder.max_server_rtt(rtt);
        }
        if let Some(interval) = config.balancer.check_interval {
            builder.check_interval(interval);
        }
        if let Some(interval) = config.balancer.check_best_interval {
            builder.check_best_interval(interval);
        }
        for server in std::mem::take(&mut config.server) {
            builder.add_server(server);
        }
        let proxy = builder.build().await?;
        if proxy.is_empty() {
            return Err(io::Error::other("No configured Shadowsocks node"));
        }
        // The official UDP manager bypasses only when the supplied balancer is empty.
        // Two explicit egress managers avoid reimplementing AEAD-2022 sessions.
        let direct = PingBalancerBuilder::new(context.clone(), Mode::TcpAndUdp)
            .build()
            .await?;
        let engine = Engine::new(
            config.acl.take().map(Arc::new),
            router,
            ecs,
            config.ipv6_first,
        );
        Ok(Arc::new(Self {
            context,
            proxy,
            direct,
            engine,
            #[cfg(target_os = "linux")]
            fwmark: config.outbound_fwmark,
        }))
    }
}
