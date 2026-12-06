//! Own listener readiness and the single native service generation.
use crate::{
    config::LocalAuth, dns_engine::relay::Relay, inbound::ListenerRun, outbound::Outbound,
    route_policy::AdaptiveRouter,
};
use shadowsocks_service::config::Config;
use std::{io, sync::Arc};

pub(crate) struct Generation {
    pub(crate) outbound: Arc<Outbound>,
    listeners: Vec<ListenerRun>,
    #[cfg(windows)]
    pub(crate) tun_luid: Option<u64>,
}
impl Generation {
    pub(crate) async fn bind(
        config: &mut Config,
        router: Option<Arc<dyn AdaptiveRouter>>,
        dns: &crate::dns::Settings,
        auth: Arc<LocalAuth>,
        tun: &crate::tun_ingress::Settings,
    ) -> io::Result<Self> {
        let ecs = dns.ecs().map_err(io::Error::other)?;
        let outbound = Outbound::new(config, router, ecs).await?;
        let mut listeners = Vec::new();
        for local in std::mem::take(&mut config.local) {
            let run = crate::inbound::bind(local.config, outbound.clone(), auth.clone()).await?;
            listeners.push(run);
        }
        let relay = Relay::new(outbound.clone(), dns.direct, dns.remote);
        if dns.enabled {
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], dns.port));
            listeners.push(crate::dns_engine::relay::bind(addr, relay.clone()).await?);
        }
        #[cfg(windows)]
        let mut tun_luid = None;
        if tun.enabled {
            let ingress = crate::tun_ingress::bind(tun, outbound.clone(), relay)?;
            #[cfg(windows)]
            {
                tun_luid = ingress.luid;
            }
            listeners.push(ingress.run);
        }
        if listeners.is_empty() {
            return Err(io::Error::other("No local listeners"));
        }
        Ok(Self {
            outbound,
            listeners,
            #[cfg(windows)]
            tun_luid,
        })
    }
    pub(crate) async fn run(self) -> io::Result<()> {
        let mut tasks = tokio::task::JoinSet::new();
        for listener in self.listeners {
            tasks.spawn(listener);
        }
        match tasks.join_next().await {
            Some(result) => result.map_err(io::Error::other)?,
            None => Err(io::Error::other("No active listeners")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Profile, Secret, fixture_secret};

    fn fixture(dns: &crate::dns::Settings) -> Config {
        let profile = Profile {
            address: "127.0.0.1:8388".into(),
            password: Secret(fixture_secret()),
            ..Profile::default()
        };
        let mut config = profile.build().unwrap();
        dns.apply(&mut config, 1080, 1081).unwrap();
        for local in &mut config.local {
            local.config.addr = Some("127.0.0.1:0".parse().unwrap());
        }
        config
    }

    #[tokio::test]
    async fn dns_listener_conflict_prevents_readiness_without_leaking_tcp_bind() {
        let occupied = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = occupied.local_addr().unwrap();
        let mut dns = crate::dns::Settings {
            enabled: true,
            port: addr.port(),
            ..Default::default()
        };
        // Ensure no pre-existing TCP conflict. The generation must fail on UDP.
        let probe = tokio::net::TcpListener::bind(addr).await.unwrap();
        drop(probe);
        let auth = Arc::new(LocalAuth::default());
        let tun = crate::tun_ingress::Settings::default();
        let mut config = fixture(&dns);
        let result = Generation::bind(&mut config, None, &dns, auth.clone(), &tun).await;
        assert!(result.is_err());
        let tcp = tokio::net::TcpListener::bind(addr).await.unwrap();

        // Disabling the optional loopback frontend must not require its port.
        dns.enabled = false;
        let mut config = fixture(&dns);
        let generation = Generation::bind(&mut config, None, &dns, auth, &tun)
            .await
            .unwrap();
        drop(generation);
        drop(tcp);
        drop(occupied);
    }
}
