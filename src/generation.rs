//! Own listener readiness and the single native service generation.
use crate::{
    config::LocalAuth, dns_engine::DnsEcs, inbound::ListenerRun, outbound::Outbound,
    route_policy::AdaptiveRouter,
};
use shadowsocks_service::config::{Config, ProtocolType};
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
        ecs: DnsEcs,
        auth: Arc<LocalAuth>,
        tun: &crate::tun_ingress::Settings,
    ) -> io::Result<Self> {
        let outbound = Outbound::new(config, router, ecs).await?;
        let mut listeners = Vec::new();
        let mut dns = None;
        for local in std::mem::take(&mut config.local) {
            let run = if matches!(local.config.protocol, ProtocolType::Dns) {
                let (run, relay) =
                    crate::dns_engine::relay::bind(local.config, outbound.clone()).await?;
                dns = Some(relay);
                run
            } else {
                crate::inbound::bind(local.config, outbound.clone(), auth.clone()).await?
            };
            listeners.push(run);
        }
        #[cfg(windows)]
        let mut tun_luid = None;
        if tun.enabled {
            let ingress = crate::tun_ingress::bind(tun, outbound.clone(), dns)?;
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
