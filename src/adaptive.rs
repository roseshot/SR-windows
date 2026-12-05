//! Bounded, opt-in online route scoring. No TLS termination or persisted history.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use shadowsocks::relay::Address;
use shadowsocks_service::local::adaptive::{AdaptiveRouter, DnsFailure};

const DIMENSIONS: usize = 4096;
const MAX_HISTORY: usize = 4096;

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub enabled: bool,
    pub allow_direct_unknown: bool,
}

impl Settings {
    pub fn router(&self, direct_dns: SocketAddr) -> Option<Arc<dyn AdaptiveRouter>> {
        self.enabled.then(|| {
            Arc::new(Router {
                allow_direct: self.allow_direct_unknown,
                dns: direct_dns,
                state: Mutex::new(State::default()),
            }) as Arc<dyn AdaptiveRouter>
        })
    }
}

struct Model {
    weights: Box<[f32]>,
}

impl Default for Model {
    fn default() -> Self {
        Self {
            weights: vec![0.0; DIMENSIONS].into_boxed_slice(),
        }
    }
}

impl Model {
    fn predict(&self, features: &[usize]) -> f32 {
        let score = features.iter().map(|&i| self.weights[i]).sum::<f32>();
        1.0 / (1.0 + (-score.clamp(-16.0, 16.0)).exp())
    }

    fn update(&mut self, features: &[usize], outcome: f32) {
        let delta = 0.05 * (outcome - self.predict(features));
        for &i in features {
            self.weights[i] = (self.weights[i] + delta).clamp(-4.0, 4.0);
        }
    }
}

#[derive(Default)]
struct History {
    direct_samples: u32,
    direct_failures: u32,
    dns_unavailable_until: Option<Instant>,
}

#[derive(Default)]
struct State {
    direct: Model,
    proxy: Model,
    history: HashMap<u64, History>,
    requests: u64,
}

struct Router {
    allow_direct: bool,
    dns: SocketAddr,
    state: Mutex<State>,
}

fn hash(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf29ce484222325, |value, byte| {
        (value ^ u64::from(*byte)).wrapping_mul(0x100000001b3)
    })
}

fn features(address: &Address) -> (u64, [usize; 4]) {
    let key = address.to_string().to_ascii_lowercase();
    let identity = hash(key.as_bytes());
    let (host, port) = match address {
        Address::DomainNameAddress(host, port) => (host.to_ascii_lowercase(), *port),
        Address::SocketAddress(addr) => (addr.ip().to_string(), addr.port()),
    };
    let suffix = host
        .rsplit_once('.')
        .map_or(host.as_str(), |(_, suffix)| suffix);
    let index = |value: u64| 1 + (value as usize % (DIMENSIONS - 1));
    (
        identity,
        [
            0,
            index(identity),
            index(hash(suffix.as_bytes())),
            index(hash(&port.to_be_bytes())),
        ],
    )
}

impl AdaptiveRouter for Router {
    fn direct_dns_endpoint(&self) -> Option<SocketAddr> {
        self.allow_direct.then_some(self.dns)
    }

    fn bypass(&self, address: &Address) -> Option<bool> {
        if !self.allow_direct {
            return Some(false);
        }
        let mut state = self.state.lock().ok()?;
        let (key, features) = features(address);
        state.requests = state.requests.wrapping_add(1);
        // No silent direct exploration for an IP-only target: its domain may be hidden.
        if !matches!(address, Address::DomainNameAddress(..)) {
            return Some(false);
        }
        if state
            .history
            .get(&key)
            .and_then(|h| h.dns_unavailable_until)
            .is_some_and(|until| until > Instant::now())
        {
            return Some(false);
        }
        let proven = state
            .history
            .get(&key)
            .is_some_and(|h| h.direct_samples >= 3 && h.direct_failures == 0);
        let direct = state.direct.predict(&features);
        let proxy = state.proxy.predict(&features);
        Some((proven && direct + 0.10 >= proxy) || state.requests.is_multiple_of(32))
    }

    fn observe_dns_failure(&self, address: &Address, failure: DnsFailure) {
        if let Ok(mut state) = self.state.lock() {
            let (key, _) = features(address);
            if state.history.len() >= MAX_HISTORY && !state.history.contains_key(&key) {
                return;
            }
            // No TCP label: resolver failure, filtering and saturation are not
            // evidence that the destination is unreachable by direct TCP.
            let cooldown = match failure {
                DnsFailure::Busy => 1,
                DnsFailure::Timeout | DnsFailure::Unavailable => 5,
                DnsFailure::InvalidName | DnsFailure::NoAnswer | DnsFailure::PolicyFiltered => 30,
            };
            let history = state.history.entry(key).or_default();
            let until = Instant::now() + Duration::from_secs(cooldown);
            history.dns_unavailable_until = Some(
                history
                    .dns_unavailable_until
                    .map_or(until, |previous| previous.max(until)),
            );
        }
    }

    fn observe_direct_dial(&self, address: &Address, connected: bool, _elapsed: Duration) {
        // A successful dial is not a successful application exchange.
        if connected {
            return;
        }
        if let Ok(mut state) = self.state.lock() {
            let (key, features) = features(address);
            state.direct.update(&features, 0.0);
            if state.history.len() >= MAX_HISTORY && !state.history.contains_key(&key) {
                state.history.clear();
            }
            let history = state.history.entry(key).or_default();
            history.direct_failures = history.direct_failures.saturating_add(1);
        }
    }

    fn observe_tunnel(
        &self,
        address: &Address,
        direct: bool,
        _sni: Option<&str>,
        up: u64,
        down: u64,
    ) {
        // Two-way transport is weak positive evidence. Missing bytes are unknown,
        // not a failure: cancellations and server-first protocols are common.
        if up == 0 || down == 0 {
            return;
        }
        if let Ok(mut state) = self.state.lock() {
            let (key, features) = features(address);
            let model = if direct {
                &mut state.direct
            } else {
                &mut state.proxy
            };
            model.update(&features, 0.75);
            // SNI is an unverified hint, not an independent positive observation.
            // Do not count the same tunnel twice.
            if direct {
                if state.history.len() >= MAX_HISTORY && !state.history.contains_key(&key) {
                    state.history.clear();
                }
                let history = state.history.entry(key).or_default();
                history.direct_samples = history.direct_samples.saturating_add(1);
                history.direct_failures = history.direct_failures.saturating_sub(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_never_explore() {
        let settings = Settings {
            enabled: true,
            ..Settings::default()
        };
        let router = settings.router("223.5.5.5:53".parse().unwrap()).unwrap();
        let address = Address::DomainNameAddress("example.com".into(), 443);
        for _ in 0..100 {
            assert_eq!(router.bypass(&address), Some(false));
        }
    }

    #[test]
    fn direct_resolver_is_available_only_with_authorization() {
        let settings = Settings {
            enabled: true,
            ..Settings::default()
        };
        let direct = "223.5.5.5:53".parse().unwrap();
        assert_eq!(settings.router(direct).unwrap().direct_dns_endpoint(), None);
        let settings = Settings {
            allow_direct_unknown: true,
            ..settings
        };
        assert_eq!(
            settings.router(direct).unwrap().direct_dns_endpoint(),
            Some(direct)
        );
    }

    #[test]
    fn dns_unavailability_suppresses_exploration_without_tcp_label() {
        let router = Router {
            allow_direct: true,
            dns: "223.5.5.5:53".parse().unwrap(),
            state: Mutex::new(State::default()),
        };
        let address = Address::DomainNameAddress("example.com".into(), 443);
        let (key, slots) = features(&address);
        router.observe_dns_failure(&address, DnsFailure::NoAnswer);
        for _ in 0..64 {
            assert_eq!(router.bypass(&address), Some(false));
        }
        let state = router.state.lock().unwrap();
        assert_eq!(state.direct.predict(&slots), 0.5);
        assert_eq!(state.history[&key].direct_failures, 0);
    }

    #[test]
    fn temporary_resolver_saturation_does_not_shorten_existing_cooldown() {
        let router = Router {
            allow_direct: true,
            dns: "223.5.5.5:53".parse().unwrap(),
            state: Mutex::new(State::default()),
        };
        let address = Address::DomainNameAddress("example.com".into(), 443);
        let (key, _) = features(&address);
        router.observe_dns_failure(&address, DnsFailure::PolicyFiltered);
        let until = router.state.lock().unwrap().history[&key].dns_unavailable_until;
        router.observe_dns_failure(&address, DnsFailure::Busy);
        assert_eq!(
            router.state.lock().unwrap().history[&key].dns_unavailable_until,
            until
        );
    }

    #[test]
    fn model_learns_positive_evidence() {
        let mut model = Model::default();
        let features = [0, 1, 2, 3];
        for _ in 0..100 {
            model.update(&features, 0.75);
        }
        assert!(model.predict(&features) > 0.65);
    }
}
