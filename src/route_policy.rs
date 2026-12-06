//! Native route decisions and feedback contract.
use shadowsocks::relay::Address;
use std::time::Duration;

/// Egress selected before DNS or connection establishment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Direct,
    Proxy,
}

/// Reason for selecting an egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionReason {
    ExplicitRule,
    Adaptive,
    Default,
    DnsHistory,
    Cname,
    GeoIp,
}

/// A single decision carried into the connection path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteDecision {
    pub route: Route,
    pub reason: DecisionReason,
}

impl RouteDecision {
    pub(crate) fn from_proxy(proxy: bool, reason: DecisionReason) -> Self {
        Self {
            route: if proxy { Route::Proxy } else { Route::Direct },
            reason,
        }
    }

    pub(crate) fn is_direct(self) -> bool {
        self.route == Route::Direct
    }
}

/// Candidate-resolution outcomes, distinct from destination transport failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsFailure {
    Unavailable,
    InvalidName,
    Busy,
    Timeout,
    NameNotFound,
    ServerFailure,
    InvalidResponse,
    NoAnswer,
    PolicyFiltered,
}

/// Outcome of a candidate cache lookup, not a DNS packet count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateCacheEvent {
    PositiveHit,
    NegativeHit,
    Miss,
}

/// Policy for destinations not explicitly covered by an ACL.
pub trait AdaptiveRouter: Send + Sync {
    /// Return true for direct, false for proxy, or None for safe proxy default.
    fn bypass(&self, address: &Address) -> Option<bool>;

    /// Whether this policy also performs adaptive routing and observation.
    fn adaptive_enabled(&self) -> bool {
        true
    }

    /// Only wrap tunnels whose target can contribute feedback to this observer.
    /// This is not a routing or admission decision.
    fn observes_tunnel(&self, address: &Address) -> bool {
        matches!(address, Address::DomainNameAddress(..))
    }

    /// Optional explicit-domain DNS source for a post-resolution IP policy.
    fn explicit_direct_dns_endpoint(&self) -> Option<std::net::SocketAddr> {
        None
    }

    /// Ordinary explicitly direct names may retain local unicast candidates.
    /// Strict GeoIP and adaptive direct resolution use public candidates only.
    fn explicit_direct_allows_local(&self) -> bool {
        false
    }

    /// Classify an already resolved candidate; never perform DNS here.
    fn explicit_direct_ip_bypassed(&self, _ip: std::net::IpAddr) -> bool {
        false
    }

    /// One direct DNS endpoint for an explicitly authorized adaptive direct route.
    fn direct_dns_endpoint(&self) -> Option<std::net::SocketAddr> {
        None
    }

    /// Observe one selected transport egress, before attempting a connection.
    /// No target identity or application success is implied.
    fn observe_route(&self, _decision: RouteDecision) {}

    /// Observe one candidate cache lookup outcome.
    fn observe_candidate_cache(&self, _event: CandidateCacheEvent) {}

    /// Observe one completed DNS relay lookup, including errors.
    fn observe_dns_source(&self, _proxy: bool) {}

    /// Observe one rejected candidate selection, independently of learning.
    fn observe_candidate_rejection(&self) {}

    /// Count QUIC Initial metadata obtained using public Initial keys, independently of TCP learning.
    fn observe_quic_initial(&self, _address: &Address, _direct: bool, _host: Option<&str>) {}

    /// Current feedback generation. Capture before selecting a route; the observer
    /// validates the token again when committing feedback.
    fn learning_epoch(&self) -> u64 {
        0
    }

    /// Clear local learning on the owning runtime, without changing routing rules.
    fn reset_learning(&self) -> bool {
        false
    }

    /// Observe a completed tunnel. The optional host is an untrusted SNI or HTTP Host hint.
    /// Byte counts are transport evidence, not application validation.
    #[allow(clippy::too_many_arguments)]
    fn observe_tunnel(
        &self,
        _address: &Address,
        _direct: bool,
        _host: Option<&str>,
        _up: u64,
        _down: u64,
        _epoch: u64,
    ) {
    }

    /// No eligible DNS candidate was obtained. Not evidence of a TCP dial failure.
    fn observe_dns_failure(&self, _address: &Address, _failure: DnsFailure, _epoch: u64) {}

    /// Observe direct transport connection establishment, never proxy-target success.
    fn observe_direct_dial(
        &self,
        _address: &Address,
        _connected: bool,
        _elapsed: Duration,
        _epoch: u64,
    ) {
    }
}
