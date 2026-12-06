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
    use std::{
        io::Write,
        net::IpAddr,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use hickory_resolver::proto::rr::RecordType;
    use tokio::net::UdpSocket;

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

    #[tokio::test]
    async fn new_proxy_provenance_remains_effective_after_many_observations() {
        let engine = Engine::new(Some(acl("[bypass_all]\n")), None, DnsEcs::default(), false);
        let name = hickory_resolver::proto::rr::Name::from_ascii("proxy.invalid.").unwrap();
        let target = Address::SocketAddress("1.2.3.4:443".parse().unwrap());
        let now = Instant::now();
        assert_eq!(engine.decide(&target, true).await.route, Route::Direct);
        {
            let mut cache = engine.provenance.lock().await;
            for n in 0..5000u32 {
                cache.observe(std::net::Ipv4Addr::from(n).into(), &name, true, 60, now);
            }
            cache.observe("1.2.3.4".parse().unwrap(), &name, true, 60, now);
        }
        let plan = engine
            .plan(&target, true, &ConnectOpts::default())
            .await
            .unwrap();
        assert_eq!(plan.decision.route, Route::Proxy);
        assert_eq!(plan.decision.reason, DecisionReason::DnsHistory);
        assert_eq!(plan.targets, vec![target]);
    }

    #[derive(Default)]
    struct Counts {
        routes: AtomicUsize,
        cname: AtomicUsize,
        geoip: AtomicUsize,
        hits: AtomicUsize,
        negative_hits: AtomicUsize,
        misses: AtomicUsize,
        rejected: AtomicUsize,
    }

    struct GeoPolicy {
        endpoint: SocketAddr,
        allow_local: bool,
        counts: Arc<Counts>,
    }

    impl AdaptiveRouter for GeoPolicy {
        fn adaptive_enabled(&self) -> bool {
            false
        }

        fn bypass(&self, _: &Address) -> Option<bool> {
            panic!("GeoIP must not act as a TCP learner")
        }

        fn explicit_direct_dns_endpoint(&self) -> Option<SocketAddr> {
            Some(self.endpoint)
        }

        fn explicit_direct_allows_local(&self) -> bool {
            self.allow_local
        }

        fn explicit_direct_ip_bypassed(&self, ip: IpAddr) -> bool {
            self.allow_local
                || ip == "1.2.3.4".parse::<IpAddr>().unwrap()
                || ip == "2400:3200::1".parse::<IpAddr>().unwrap()
        }

        fn observe_route(&self, decision: RouteDecision) {
            self.counts.routes.fetch_add(1, Ordering::Relaxed);
            match decision.reason {
                DecisionReason::Cname => {
                    self.counts.cname.fetch_add(1, Ordering::Relaxed);
                }
                DecisionReason::GeoIp => {
                    self.counts.geoip.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }

        fn observe_candidate_cache(&self, event: CandidateCacheEvent) {
            let count = match event {
                CandidateCacheEvent::PositiveHit => &self.counts.hits,
                CandidateCacheEvent::NegativeHit => &self.counts.negative_hits,
                CandidateCacheEvent::Miss => &self.counts.misses,
            };
            count.fetch_add(1, Ordering::Relaxed);
        }

        fn observe_candidate_rejection(&self) {
            self.counts.rejected.fetch_add(1, Ordering::Relaxed);
        }
    }

    // A local UDP-only DNS fixture. Proxy aliases may appear in the empty
    // AAAA family while the A family supplies the numerical destination.
    fn route_fixture_answer(bytes: &[u8]) -> Vec<u8> {
        let request = Message::from_vec(bytes).unwrap();
        let query = &request.queries[0];
        let name = query.name().to_ascii();
        let a = query.query_type() == RecordType::A;
        let proxy_alias = name.starts_with("alias-proxy.") || name.starts_with("alias-private.");
        let direct_alias = name.starts_with("alias-direct.") && a;
        let alias: Option<&[u8]> = if proxy_alias && !a {
            Some(b"\x05proxy\x06direct\x07invalid\0")
        } else if direct_alias {
            Some(b"\x06direct\x07invalid\0")
        } else {
            None
        };
        let ips: &[&str] = if a {
            if name.starts_with("mixed.") {
                &["8.8.8.8", "1.2.3.4"]
            } else if name.starts_with("foreign.") {
                &["8.8.8.8"]
            } else if name.starts_with("private.") || name.starts_with("alias-private.") {
                &["127.0.0.1"]
            } else if proxy_alias || direct_alias {
                &["1.2.3.4"]
            } else {
                &[]
            }
        } else if name.starts_with("v6.") {
            &["2400:3200::1"]
        } else {
            &[]
        };
        let mut end = 12;
        while bytes[end] != 0 {
            end += 1 + usize::from(bytes[end]);
        }
        end += 5;
        let mut response = bytes[..2].to_vec();
        response.extend_from_slice(&[0x81, 0x80, 0, 1]);
        let count = (ips.len() + usize::from(alias.is_some())) as u16;
        response.extend_from_slice(&count.to_be_bytes());
        response.extend_from_slice(&[0; 4]);
        response.extend_from_slice(&bytes[12..end]);
        if let Some(alias) = alias {
            response.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 30]);
            response.extend_from_slice(&(alias.len() as u16).to_be_bytes());
            response.extend_from_slice(alias);
        }
        for ip in ips {
            response.extend_from_slice(alias.unwrap_or(&[0xc0, 0x0c]));
            response.extend_from_slice(&(if a { 1u16 } else { 28 }).to_be_bytes());
            response.extend_from_slice(&[0, 1, 0, 0, 0, 30]);
            match ip.parse::<IpAddr>().unwrap() {
                IpAddr::V4(ip) => {
                    response.extend_from_slice(&[0, 4]);
                    response.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    response.extend_from_slice(&[0, 16]);
                    response.extend_from_slice(&ip.octets());
                }
            }
        }
        response
    }

    async fn route_fixture() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = socket.local_addr().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let task = tokio::spawn(async move {
            let mut bytes = [0u8; 512];
            loop {
                let (length, peer) = socket.recv_from(&mut bytes).await.unwrap();
                observed.fetch_add(1, Ordering::Relaxed);
                let response = route_fixture_answer(&bytes[..length]);
                socket.send_to(&response, peer).await.unwrap();
            }
        });
        (endpoint, calls, task)
    }

    #[tokio::test]
    async fn native_route_plan_preserves_geoip_cname_and_numeric_pinning() {
        let (endpoint, calls, fixture) = route_fixture().await;
        let rules =
            "[bypass_all]\n[bypass_list]\n||direct.invalid\n[proxy_list]\n||proxy.direct.invalid\n";
        let counts = Arc::new(Counts::default());
        let engine = Engine::new(
            Some(acl(rules)),
            Some(Arc::new(GeoPolicy {
                endpoint,
                allow_local: false,
                counts: counts.clone(),
            })),
            DnsEcs::default(),
            false,
        );
        let opts = ConnectOpts::default();
        let named = |host: &str, port| Address::DomainNameAddress(host.into(), port);
        for target in [
            named("proxy.direct.invalid", 443),
            Address::SocketAddress("1.2.3.4:443".parse().unwrap()),
        ] {
            let plan = engine.plan(&target, true, &opts).await.unwrap();
            assert_eq!(plan.targets, vec![target]);
        }
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert!(engine.adaptive_router().is_none());
        for (host, port, direct, expected) in [
            ("mixed.direct.invalid", 443, true, "1.2.3.4:443"),
            ("mixed.direct.invalid", 80, true, "1.2.3.4:80"),
            ("foreign.direct.invalid", 443, false, "8.8.8.8:443"),
            ("v6.direct.invalid", 443, true, "[2400:3200::1]:443"),
            ("alias-proxy.direct.invalid", 443, false, "1.2.3.4:443"),
            ("alias-proxy.direct.invalid", 80, false, "1.2.3.4:80"),
            ("alias-direct.direct.invalid", 443, true, "1.2.3.4:443"),
            ("foreign.unknown.invalid", 443, true, "8.8.8.8:443"),
            ("alias-proxy.unknown.invalid", 443, false, "1.2.3.4:443"),
        ] {
            let plan = engine.plan(&named(host, port), true, &opts).await.unwrap();
            assert_eq!(plan.decision.is_direct(), direct, "{host}");
            assert_eq!(
                plan.targets,
                vec![Address::SocketAddress(expected.parse().unwrap())],
                "{host}"
            );
        }
        assert_eq!(calls.load(Ordering::Relaxed), 14);
        for _ in 0..2 {
            assert_eq!(
                engine
                    .plan(&named("private.direct.invalid", 443), false, &opts)
                    .await
                    .err(),
                Some(DnsFailure::PolicyFiltered)
            );
        }
        assert_eq!(calls.load(Ordering::Relaxed), 16);
        assert_eq!(counts.routes.load(Ordering::Relaxed), 11);
        assert_eq!(counts.cname.load(Ordering::Relaxed), 3);
        assert_eq!(counts.geoip.load(Ordering::Relaxed), 5);
        assert_eq!(counts.hits.load(Ordering::Relaxed), 2);
        assert_eq!(counts.negative_hits.load(Ordering::Relaxed), 1);
        assert_eq!(counts.misses.load(Ordering::Relaxed), 8);
        assert_eq!(counts.rejected.load(Ordering::Relaxed), 2);

        // A fresh generation with GeoIP disabled still enforces the Proxy
        // alias restriction: private numerical targets must never be exported.
        let engine = Engine::new(
            Some(acl(rules)),
            Some(Arc::new(GeoPolicy {
                endpoint,
                allow_local: true,
                counts: Arc::new(Counts::default()),
            })),
            DnsEcs::default(),
            false,
        );
        for (host, direct, expected) in [
            ("foreign.direct.invalid", true, "8.8.8.8:443"),
            ("private.direct.invalid", true, "127.0.0.1:443"),
            ("alias-proxy.direct.invalid", false, "1.2.3.4:443"),
        ] {
            let plan = engine.plan(&named(host, 443), false, &opts).await.unwrap();
            assert_eq!(plan.decision.is_direct(), direct, "{host}");
            assert_eq!(
                plan.targets,
                vec![Address::SocketAddress(expected.parse().unwrap())]
            );
        }
        assert_eq!(
            engine
                .plan(&named("alias-private.direct.invalid", 443), false, &opts)
                .await
                .err(),
            Some(DnsFailure::PolicyFiltered)
        );
        assert_eq!(calls.load(Ordering::Relaxed), 24);
        fixture.abort();
    }
}
