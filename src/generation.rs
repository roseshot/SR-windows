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
}
impl Generation {
    pub(crate) async fn bind(
        config: &mut Config,
        router: Option<Arc<dyn AdaptiveRouter>>,
        ecs: DnsEcs,
        auth: Arc<LocalAuth>,
    ) -> io::Result<Self> {
        let outbound = Outbound::new(config, router, ecs).await?;
        let mut listeners = Vec::new();
        for local in std::mem::take(&mut config.local) {
            let run = if matches!(local.config.protocol, ProtocolType::Dns) {
                crate::dns_engine::relay::bind(local.config, outbound.clone()).await?
            } else {
                crate::inbound::bind(local.config, outbound.clone(), auth.clone()).await?
            };
            listeners.push(run);
        }
        if listeners.is_empty() {
            return Err(io::Error::other("No local listeners"));
        }
        Ok(Self {
            outbound,
            listeners,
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
