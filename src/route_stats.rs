//! Generation-scoped aggregate routing diagnostics. No destination identity.

use std::sync::atomic::{AtomicU64, Ordering};

use shadowsocks_service::local::adaptive::{
    CandidateCacheEvent, DecisionReason, Route, RouteDecision,
};

#[derive(Default)]
pub struct RouteStats {
    routes: [AtomicU64; 2],
    reasons: [AtomicU64; 6],
    cache: [AtomicU64; 3],
    dns: [AtomicU64; 2],
    rejected: AtomicU64,
    quic: [AtomicU64; 2],
    quic_host: AtomicU64,
    quic_mismatch: AtomicU64,
}

impl RouteStats {
    pub fn reset(&self) {
        for counter in self
            .routes
            .iter()
            .chain(&self.reasons)
            .chain(&self.cache)
            .chain(&self.dns)
            .chain(std::iter::once(&self.rejected))
            .chain(&self.quic)
            .chain([&self.quic_host, &self.quic_mismatch])
        {
            counter.store(0, Ordering::Relaxed);
        }
    }

    pub fn route(&self, decision: RouteDecision) {
        let route = usize::from(decision.route == Route::Proxy);
        let reason = match decision.reason {
            DecisionReason::ExplicitRule => 0,
            DecisionReason::Default => 1,
            DecisionReason::Adaptive => 2,
            DecisionReason::DnsHistory => 3,
            DecisionReason::Cname => 4,
            DecisionReason::GeoIp => 5,
        };
        self.routes[route].fetch_add(1, Ordering::Relaxed);
        self.reasons[reason].fetch_add(1, Ordering::Relaxed);
    }

    pub fn cache(&self, event: CandidateCacheEvent) {
        let index = match event {
            CandidateCacheEvent::PositiveHit => 0,
            CandidateCacheEvent::NegativeHit => 1,
            CandidateCacheEvent::Miss => 2,
        };
        self.cache[index].fetch_add(1, Ordering::Relaxed);
    }

    pub fn dns_source(&self, proxy: bool) {
        self.dns[usize::from(proxy)].fetch_add(1, Ordering::Relaxed);
    }

    pub fn reject(&self) {
        self.rejected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn quic_initial(&self, direct: bool, has_host: bool, mismatch: bool) {
        self.quic[usize::from(!direct)].fetch_add(1, Ordering::Relaxed);
        if has_host {
            self.quic_host.fetch_add(1, Ordering::Relaxed);
        }
        if mismatch {
            self.quic_mismatch.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn summary(&self) -> String {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        format!(
            "Routes (selected): direct {} / proxy {} | ACL {} default {} ML {} DNS history {} CNAME {} GeoIP {}\nDNS relay: direct {} / remote {} | candidate cache +hit {} -hit {} miss {} | rejected {}\nQUIC Initial packets: direct {} / proxy {} | visible SNI {} | host mismatches {}",
            read(&self.routes[0]),
            read(&self.routes[1]),
            read(&self.reasons[0]),
            read(&self.reasons[1]),
            read(&self.reasons[2]),
            read(&self.reasons[3]),
            read(&self.reasons[4]),
            read(&self.reasons[5]),
            read(&self.dns[0]),
            read(&self.dns[1]),
            read(&self.cache[0]),
            read(&self.cache[1]),
            read(&self.cache[2]),
            read(&self.rejected),
            read(&self.quic[0]),
            read(&self.quic[1]),
            read(&self.quic_host),
            read(&self.quic_mismatch),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_route_cache_and_dns_counters_reset() {
        let stats = RouteStats::default();
        stats.route(RouteDecision {
            route: Route::Proxy,
            reason: DecisionReason::Cname,
        });
        stats.route(RouteDecision {
            route: Route::Direct,
            reason: DecisionReason::GeoIp,
        });
        stats.cache(CandidateCacheEvent::PositiveHit);
        stats.cache(CandidateCacheEvent::NegativeHit);
        stats.cache(CandidateCacheEvent::Miss);
        stats.dns_source(false);
        stats.dns_source(true);
        stats.reject();
        stats.quic_initial(true, true, false);
        stats.quic_initial(false, true, true);
        stats.quic_initial(false, false, false);
        let summary = stats.summary();
        assert!(summary.contains("direct 1 / proxy 1"));
        assert!(summary.contains("CNAME 1 GeoIP 1"));
        assert!(summary.contains("direct 1 / remote 1"));
        assert!(summary.contains("+hit 1 -hit 1 miss 1 | rejected 1"));
        assert!(summary.contains("QUIC Initial packets: direct 1 / proxy 2"));
        assert!(summary.contains("visible SNI 2 | host mismatches 1"));
        stats.reset();
        assert_eq!(stats.summary(), RouteStats::default().summary());
    }
}
