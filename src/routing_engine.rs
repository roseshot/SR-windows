//! Generation-owned routing engine. It selects one DNS source and egress before dialing.
use crate::{
    dns_engine::{
        DnsEcs,
        candidates::{self, CandidateCache},
        provenance::Provenance,
    },
    observe,
    route_policy::{
        AdaptiveRouter, CandidateCacheEvent, DecisionReason, DnsFailure, RouteDecision,
    },
};
use hickory_resolver::proto::op::{Message, Query};
use shadowsocks::{net::ConnectOpts, relay::Address};
use shadowsocks_service::acl::AccessControl;
use std::{net::SocketAddr, sync::Arc, time::Instant};
use tokio::sync::Mutex;

pub(crate) struct RoutePlan {
    pub(crate) decision: RouteDecision,
    pub(crate) targets: Vec<Address>,
    pub(crate) epoch: u64,
}

pub(crate) struct Engine {
    acl: Option<Arc<AccessControl>>,
    router: Option<Arc<dyn AdaptiveRouter>>,
    ecs: DnsEcs,
    ipv6_first: bool,
    candidates: CandidateCache,
    provenance: Mutex<Provenance>,
}

impl Engine {
    pub(crate) fn new(
        acl: Option<Arc<AccessControl>>,
        router: Option<Arc<dyn AdaptiveRouter>>,
        ecs: DnsEcs,
        ipv6_first: bool,
    ) -> Self {
        Self {
            acl,
            router,
            ecs,
            ipv6_first,
            candidates: CandidateCache::default(),
            provenance: Mutex::new(Provenance::default()),
        }
    }

    pub(crate) fn ipv6_first(&self) -> bool {
        self.ipv6_first
    }
    pub(crate) fn dns_ecs(&self) -> DnsEcs {
        self.ecs
    }
    pub(crate) fn explicit_proxy_rule(&self, target: &Address) -> Option<bool> {
        // The current Silvroute policy compiles domain-only GeoSite rules.
        // IP-only GeoIP / IP ACLs are deliberately outside the V1 scope.
        match target {
            Address::DomainNameAddress(host, _) => {
                self.acl.as_ref()?.check_host_in_proxy_list(host)
            }
            Address::SocketAddress(_) => None,
        }
    }
    pub(crate) fn adaptive_router(&self) -> Option<&Arc<dyn AdaptiveRouter>> {
        self.router
            .as_ref()
            .filter(|router| router.adaptive_enabled())
    }
    pub(crate) fn tunnel_observer(&self, target: &Address) -> Option<Arc<dyn AdaptiveRouter>> {
        self.adaptive_router()
            .filter(|router| router.observes_tunnel(target))
            .cloned()
    }
    pub(crate) fn epoch(&self) -> u64 {
        self.router
            .as_ref()
            .map_or(0, |router| router.learning_epoch())
    }
    pub(crate) fn observe_route(&self, decision: RouteDecision) {
        if let Some(router) = &self.router {
            router.observe_route(decision);
        }
    }
    pub(crate) fn observe_candidate_cache(&self, event: CandidateCacheEvent) {
        if let Some(router) = &self.router {
            router.observe_candidate_cache(event);
        }
    }
    pub(crate) fn observe_dns_source(&self, proxy: bool) {
        if let Some(router) = &self.router {
            router.observe_dns_source(proxy);
        }
    }
    pub(crate) fn observe_dns_failure(
        &self,
        target: &Address,
        failure: DnsFailure,
        epoch: u64,
        adaptive: bool,
    ) {
        if let Some(router) = &self.router {
            router.observe_candidate_rejection();
            if adaptive {
                router.observe_dns_failure(target, failure, epoch);
            }
        }
    }
    pub(crate) fn observe_direct_dial(
        &self,
        target: &Address,
        connected: bool,
        elapsed: std::time::Duration,
        epoch: u64,
    ) {
        if let Some(router) = &self.router {
            router.observe_direct_dial(target, connected, elapsed, epoch);
        }
    }
    pub(crate) fn observe_quic(&self, target: &Address, direct: bool, data: &[u8]) {
        if let Some(router) = &self.router
            && let Some(observation) = observe::quic_initial::inspect(data)
        {
            router.observe_quic_initial(target, direct, observation.host.as_deref());
        }
    }
    pub(crate) fn default_decision(&self) -> RouteDecision {
        RouteDecision::from_proxy(
            self.adaptive_router().is_some()
                || self
                    .acl
                    .as_ref()
                    .is_none_or(|acl| acl.is_default_in_proxy_list()),
            DecisionReason::Default,
        )
    }
    pub(crate) async fn decide(&self, target: &Address, tcp: bool) -> RouteDecision {
        if let Some(proxy) = self.explicit_proxy_rule(target) {
            return RouteDecision::from_proxy(proxy, DecisionReason::ExplicitRule);
        }
        if let Address::SocketAddress(socket) = target
            && self
                .provenance
                .lock()
                .await
                .requires_proxy(socket.ip(), Instant::now())
        {
            return RouteDecision::from_proxy(true, DecisionReason::DnsHistory);
        }
        if tcp
            && let Some(direct) = self
                .adaptive_router()
                .and_then(|router| router.bypass(target))
        {
            return RouteDecision::from_proxy(!direct, DecisionReason::Adaptive);
        }
        self.default_decision()
    }
    /// DNS relay never consults the TCP learner. Bootstrap is selected separately.
    pub(crate) fn dns_proxy(&self, host: &str) -> bool {
        self.explicit_proxy_rule(&Address::DomainNameAddress(
            host.trim_end_matches('.').to_ascii_lowercase(),
            0,
        ))
        .unwrap_or(!self.default_decision().is_direct())
    }
    pub(crate) async fn record_dns(&self, query: &Query, response: &Message, proxy: bool) {
        let Some(chain) = candidates::answer_chain(response, query, response.metadata.id) else {
            return;
        };
        let proxy = proxy || chain.proxy_alias(self);
        let now = Instant::now();
        let mut cache = self.provenance.lock().await;
        for (ip, ttl) in chain.addresses {
            cache.observe(ip, query.name(), proxy, ttl, now);
        }
    }
    /// An original domain is retained for observation; only the plan's targets are dialed.
    pub(crate) async fn plan(
        &self,
        target: &Address,
        tcp: bool,
        opts: &ConnectOpts,
    ) -> Result<RoutePlan, DnsFailure> {
        let epoch = self.epoch();
        let mut decision = self.decide(target, tcp).await;
        let mut targets = vec![target.clone()];
        if decision.is_direct() && matches!(target, Address::DomainNameAddress(..)) {
            let adaptive = decision.reason == DecisionReason::Adaptive;
            let explicit = decision.reason == DecisionReason::ExplicitRule;
            let endpoint = if adaptive {
                self.adaptive_router()
                    .and_then(|router| router.direct_dns_endpoint())
            } else {
                self.router
                    .as_ref()
                    .and_then(|router| router.explicit_direct_dns_endpoint())
            };
            let geo_gate = !adaptive
                && explicit
                && self
                    .router
                    .as_ref()
                    .is_some_and(|router| !router.explicit_direct_allows_local());
            let allow_local = !adaptive && !geo_gate;
            let result = match endpoint {
                Some(endpoint) => {
                    self.candidates
                        .select_at(self, target, opts, endpoint, allow_local)
                        .await
                }
                None => Err(DnsFailure::Unavailable),
            };
            let resolved = match result {
                Ok(result) => result,
                Err(failure) => {
                    self.observe_dns_failure(target, failure, epoch, adaptive);
                    return Err(failure);
                }
            };
            let direct: Vec<SocketAddr> = if resolved.proxy_alias {
                Vec::new()
            } else {
                resolved
                    .addresses
                    .iter()
                    .copied()
                    .filter(|candidate| {
                        !geo_gate
                            || self.router.as_ref().is_some_and(|router| {
                                router.explicit_direct_ip_bypassed(candidate.ip())
                            })
                    })
                    .collect()
            };
            if resolved.proxy_alias || direct.is_empty() {
                let candidate = *resolved.addresses.first().ok_or(DnsFailure::NoAnswer)?;
                decision = RouteDecision::from_proxy(
                    true,
                    if resolved.proxy_alias {
                        DecisionReason::Cname
                    } else {
                        DecisionReason::GeoIp
                    },
                );
                targets = vec![Address::SocketAddress(candidate)];
            } else {
                if geo_gate {
                    decision = RouteDecision::from_proxy(false, DecisionReason::GeoIp);
                }
                targets = direct.into_iter().map(Address::SocketAddress).collect();
            }
        }
        self.observe_route(decision);
        Ok(RoutePlan {
            decision,
            targets,
            epoch,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route_policy::Route;
    use std::io::Write;

    fn acl(rules: &str) -> Arc<AccessControl> {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(rules.as_bytes()).unwrap();
        Arc::new(AccessControl::load_from_file(file.path()).unwrap())
    }

    #[tokio::test]
    async fn named_proxy_preserves_original_target_and_never_resolves_locally() {
        let engine = Engine::new(
            Some(acl("[bypass_all]\n[proxy_list]\n||proxy.invalid\n")),
            None,
            DnsEcs::default(),
            false,
        );
        let target = Address::DomainNameAddress("proxy.invalid".into(), 443);
        let plan = engine
            .plan(&target, true, &ConnectOpts::default())
            .await
            .unwrap();
        assert_eq!(plan.decision.route, Route::Proxy);
        assert_eq!(plan.decision.reason, DecisionReason::ExplicitRule);
        assert_eq!(plan.targets, vec![target]);
        assert!(engine.dns_proxy("proxy.invalid."));
    }

    #[tokio::test]
    async fn default_proxy_and_dns_provenance_do_not_authorize_direct() {
        let target = Address::SocketAddress("1.2.3.4:443".parse().unwrap());
        let engine = Engine::new(None, None, DnsEcs::default(), false);
        assert_eq!(engine.decide(&target, true).await.route, Route::Proxy);
        let engine = Engine::new(Some(acl("[bypass_all]\n")), None, DnsEcs::default(), false);
        let ip = "1.2.3.4".parse().unwrap();
        let name = hickory_resolver::proto::rr::Name::from_ascii("proxy.invalid.").unwrap();
        engine
            .provenance
            .lock()
            .await
            .observe(ip, &name, true, 60, Instant::now());
        let decision = engine.decide(&target, false).await;
        assert_eq!(decision.route, Route::Proxy);
        assert_eq!(decision.reason, DecisionReason::DnsHistory);
    }
}
