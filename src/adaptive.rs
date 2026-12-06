//! Local, bounded contextual learning. Transport evidence is not application success.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use shadowsocks::relay::Address;
use shadowsocks_service::local::adaptive::{AdaptiveRouter, DnsFailure};

const DIMENSIONS: usize = 4096;
const MAX_HISTORY: usize = 2048;
const HISTORY_TTL: Duration = Duration::from_secs(30 * 60);
const GLOBAL_PROBE_INTERVAL: Duration = Duration::from_secs(10);
const TARGET_PROBE_INTERVAL: Duration = Duration::from_secs(60);
const DIAL_COOLDOWN: Duration = Duration::from_secs(120);
const HOST_MISMATCH_COOLDOWN: Duration = Duration::from_secs(300);
const WEAK_SUCCESS: f32 = 0.75;

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub enabled: bool,
    pub allow_direct_unknown: bool,
}

#[derive(Default)]
pub struct LearningStats {
    direct: AtomicU64,
    proxy: AtomicU64,
    dns_failures: AtomicU64,
    dial_failures: AtomicU64,
    two_way: AtomicU64,
    host_mismatches: AtomicU64,
    history_entries: AtomicU64,
}

impl LearningStats {
    pub fn reset(&self) {
        for counter in [
            &self.direct,
            &self.proxy,
            &self.dns_failures,
            &self.dial_failures,
            &self.two_way,
            &self.host_mismatches,
            &self.history_entries,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
    }

    fn decision(&self, direct: bool) {
        let counter = if direct { &self.direct } else { &self.proxy };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn history_size(&self, state: &State) {
        self.history_entries
            .store(state.history.entries.len() as u64, Ordering::Relaxed);
    }

    pub fn summary(&self) -> String {
        format!(
            "Learner: direct {} / proxy {} | DNS failures {} | dial failures {} | two-way observations {} | host mismatches {} | history {}/{MAX_HISTORY}",
            self.direct.load(Ordering::Relaxed),
            self.proxy.load(Ordering::Relaxed),
            self.dns_failures.load(Ordering::Relaxed),
            self.dial_failures.load(Ordering::Relaxed),
            self.two_way.load(Ordering::Relaxed),
            self.host_mismatches.load(Ordering::Relaxed),
            self.history_entries.load(Ordering::Relaxed),
        )
    }
}

impl Settings {
    pub fn router(
        &self,
        direct_dns: SocketAddr,
        stats: Option<Arc<LearningStats>>,
    ) -> Option<Arc<dyn AdaptiveRouter>> {
        self.enabled.then(|| {
            Arc::new(Router {
                allow_direct: self.allow_direct_unknown,
                dns: direct_dns,
                state: Mutex::new(LearningState::default()),
                stats: stats.unwrap_or_default(),
            }) as Arc<dyn AdaptiveRouter>
        })
    }
}

struct Model {
    weights: Box<[f32]>,
    squared_gradients: Box<[f32]>,
}

impl Default for Model {
    fn default() -> Self {
        Self {
            weights: vec![0.0; DIMENSIONS].into_boxed_slice(),
            squared_gradients: vec![0.001; DIMENSIONS].into_boxed_slice(),
        }
    }
}

impl Model {
    fn predict(&self, features: &[usize]) -> f32 {
        let score = features.iter().map(|&i| self.weights[i]).sum::<f32>();
        1.0 / (1.0 + (-score.clamp(-16.0, 16.0)).exp())
    }

    fn update(&mut self, features: &[usize], outcome: f32) {
        let gradient = outcome - self.predict(features);
        for &i in features {
            let sum = &mut self.squared_gradients[i];
            *sum = (*sum + gradient * gradient).min(1024.0);
            self.weights[i] = (self.weights[i] + 0.1 * gradient / sum.sqrt()).clamp(-4.0, 4.0);
        }
    }
}

// Authorization uses the exact canonical destination, not a feature hash.
// Limit retained names and reject ambiguous/non-ASCII domain forms.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Target {
    host: Arc<str>,
    port: u16,
}

fn canonical_host(host: &str) -> Option<&str> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty()
        || host.len() > 253
        || !host.contains('.')
        || host.parse::<std::net::IpAddr>().is_ok()
        || !host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some(host)
}

impl Target {
    fn from_address(address: &Address) -> Option<Self> {
        let Address::DomainNameAddress(host, port) = address else {
            return None;
        };
        let host = canonical_host(host)?;
        Some(Self {
            host: if host.bytes().any(|byte| byte.is_ascii_uppercase()) {
                Arc::from(host.to_ascii_lowercase())
            } else {
                Arc::from(host)
            },
            port: *port,
        })
    }

    fn features<'a>(&self, buffer: &'a mut [usize; 6]) -> &'a [usize] {
        let suffix = self.host.rsplit_once('.').map_or("", |(_, suffix)| suffix);
        // A suffix feature, not a public-suffix/registrable-domain assertion.
        let parent = self.host.split_once('.').map_or("", |(_, rest)| rest);
        let index = |tag, value: &[u8]| 1 + (hash(tag, value) as usize % (DIMENSIONS - 1));
        *buffer = [
            0,
            index(1, self.host.as_bytes()),
            index(2, parent.as_bytes()),
            index(3, suffix.as_bytes()),
            index(4, &self.port.to_be_bytes()),
            index(5, &[self.host.split('.').count() as u8]),
        ];
        buffer.sort_unstable();
        // Deduplicate hash collisions just as the original vector did.
        let mut used = 1;
        for index in 1..buffer.len() {
            if buffer[index] != buffer[used - 1] {
                buffer[used] = buffer[index];
                used += 1;
            }
        }
        &buffer[..used]
    }
}

fn hash(tag: u8, bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(0xcbf29ce484222325 ^ u64::from(tag), |value, byte| {
            (value ^ u64::from(*byte)).wrapping_mul(0x100000001b3)
        })
}

// Fractional evidence with a bounded effective sample size. The posterior
// describes the weak transport reward, not a calibrated success probability.
#[derive(Default)]
struct Evidence {
    positive: f32,
    negative: f32,
}

impl Evidence {
    fn count(&self) -> f32 {
        self.positive + self.negative
    }

    fn update(&mut self, reward: f32) {
        if self.count() >= 32.0 {
            self.positive *= 0.95;
            self.negative *= 0.95;
        }
        self.positive += reward;
        self.negative += 1.0 - reward;
    }

    fn lower_score(&self) -> f32 {
        let alpha = 1.0 + self.positive;
        let beta = 1.0 + self.negative;
        let mean = alpha / (alpha + beta);
        let deviation = (mean * (1.0 - mean) / (alpha + beta + 1.0)).sqrt();
        (mean - deviation).max(0.0)
    }

    fn proven(&self) -> bool {
        self.count() >= 8.0 && self.lower_score() >= 0.55
    }
}

struct History {
    direct: Evidence,
    proxy: Evidence,
    dial_ms: Option<f32>,
    blocked_until: Option<Instant>,
    last_probe: Option<Instant>,
    observed: Instant,
    touched: Instant,
}

impl History {
    fn new(now: Instant) -> Self {
        Self {
            direct: Evidence::default(),
            proxy: Evidence::default(),
            dial_ms: None,
            blocked_until: None,
            last_probe: None,
            observed: now,
            touched: now,
        }
    }

    fn block(&mut self, now: Instant, duration: Duration) {
        let until = now + duration;
        self.blocked_until = Some(self.blocked_until.map_or(until, |old| old.max(until)));
    }

    fn blocked(&self, now: Instant) -> bool {
        self.blocked_until.is_some_and(|until| until > now)
    }
}

// Two bounded indexes maintain O(log n) recency updates without a full scan
// on eviction. Expiry is based on observations, not decision reads.
#[derive(Default)]
struct HistoryCache {
    entries: HashMap<Target, History>,
    recency: BTreeSet<(Instant, Target)>,
}

impl HistoryCache {
    fn remove(&mut self, target: &Target) {
        if let Some(history) = self.entries.remove(target) {
            self.recency.remove(&(history.touched, target.clone()));
        }
    }

    fn touch(&mut self, target: &Target, now: Instant) -> Option<&mut History> {
        if self
            .entries
            .get(target)
            .is_some_and(|history| now.duration_since(history.observed) >= HISTORY_TTL)
        {
            self.remove(target);
        }
        let history = self.entries.get_mut(target)?;
        let (_, stored) = self
            .recency
            .take(&(history.touched, target.clone()))
            .expect("retained history recency");
        history.touched = now;
        self.recency.insert((now, stored));
        Some(history)
    }

    fn observe(&mut self, target: &Target, now: Instant) -> &mut History {
        if self.touch(target, now).is_none() {
            if self.entries.len() >= MAX_HISTORY
                && let Some((_, oldest)) = self.recency.first().cloned()
            {
                self.remove(&oldest);
            }
            self.entries.insert(target.clone(), History::new(now));
            self.recency.insert((now, target.clone()));
        }
        let history = self.entries.get_mut(target).expect("inserted history");
        history.observed = now;
        history
    }
}

#[derive(Default)]
struct State {
    direct: Model,
    proxy: Model,
    history: HistoryCache,
    last_probe: Option<Instant>,
}

impl State {
    fn choose(&mut self, target: &Target, now: Instant) -> bool {
        let Some(history) = self.history.touch(target, now) else {
            return false;
        };
        if history.blocked(now) {
            return false;
        }
        if history.direct.proven() {
            let mut buffer = [0; 6];
            let features = target.features(&mut buffer);
            // Only direct dial latency is observed. Do not invent proxy RTT.
            let latency_penalty = history.dial_ms.unwrap_or(0.0).min(2000.0) / 10000.0;
            return self.direct.predict(features) + 0.10
                >= self.proxy.predict(features) + latency_penalty;
        }
        // No cold-start direct disclosure. An opted-in user allows a probe only
        // after observed proxy exchanges, with global and destination rate caps.
        if history.proxy.count() < 2.0
            || history
                .last_probe
                .is_some_and(|last| now.duration_since(last) < TARGET_PROBE_INTERVAL)
            || self
                .last_probe
                .is_some_and(|last| now.duration_since(last) < GLOBAL_PROBE_INTERVAL)
        {
            return false;
        }
        history.last_probe = Some(now);
        self.last_probe = Some(now);
        true
    }

    fn dns_failure(&mut self, target: &Target, failure: DnsFailure, now: Instant) {
        let seconds = match failure {
            DnsFailure::Busy => 1,
            DnsFailure::Timeout
            | DnsFailure::Unavailable
            | DnsFailure::ServerFailure
            | DnsFailure::InvalidResponse => 5,
            DnsFailure::InvalidName
            | DnsFailure::NameNotFound
            | DnsFailure::NoAnswer
            | DnsFailure::PolicyFiltered => 30,
        };
        self.history
            .observe(target, now)
            .block(now, Duration::from_secs(seconds));
    }

    fn direct_dial(&mut self, target: &Target, connected: bool, elapsed: Duration, now: Instant) {
        let history = self.history.observe(target, now);
        if connected {
            let ms = (elapsed.as_secs_f32() * 1000.0).min(4000.0);
            history.dial_ms = Some(history.dial_ms.map_or(ms, |old| old * 0.8 + ms * 0.2));
        } else {
            history.direct.update(0.0);
            history.block(now, DIAL_COOLDOWN);
            self.direct.update(target.features(&mut [0; 6]), 0.0);
        }
    }

    fn tunnel(&mut self, target: &Target, direct: bool, mismatch: bool, now: Instant) {
        let history = self.history.observe(target, now);
        // An untrusted SNI or HTTP Host mismatch can only restrict direct access.
        // It is neither a positive nor a negative transport reward.
        if mismatch {
            history.block(now, HOST_MISMATCH_COOLDOWN);
            return;
        }
        let (model, evidence) = if direct {
            (&mut self.direct, &mut history.direct)
        } else {
            (&mut self.proxy, &mut history.proxy)
        };
        evidence.update(WEAK_SUCCESS);
        model.update(target.features(&mut [0; 6]), WEAK_SUCCESS);
    }
}

// One lock owns the feedback token, the period and the optional model.
// Aging and manual reset invalidate the same token. No model is allocated
// until a current, eligible observation needs one.
struct LearningState {
    started: Instant,
    epoch: u64,
    model: Option<State>,
}

impl Default for LearningState {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            epoch: 0,
            model: None,
        }
    }
}

impl LearningState {
    fn advance(&mut self, now: Instant) {
        self.started = now;
        self.epoch = self.epoch.wrapping_add(1);
        self.model = None;
    }

    fn refresh(&mut self, now: Instant, stats: &LearningStats) {
        if now.duration_since(self.started) >= HISTORY_TTL {
            self.advance(now);
            stats.history_entries.store(0, Ordering::Relaxed);
        }
    }
}

struct Router {
    allow_direct: bool,
    dns: SocketAddr,
    state: Mutex<LearningState>,
    stats: Arc<LearningStats>,
}

impl Router {
    // Refresh before admitting any feedback, even if no decision occurred
    // since the period ended. The token check and state mutation share a lock.
    fn feedback(&self, epoch: u64, apply: impl FnOnce(&mut LearningState, Instant)) {
        if let Ok(mut state) = self.state.lock() {
            let now = Instant::now();
            state.refresh(now, &self.stats);
            if state.epoch == epoch {
                apply(&mut state, now);
            }
        }
    }
}

impl AdaptiveRouter for Router {
    fn observes_tunnel(&self, address: &Address) -> bool {
        matches!(address, Address::DomainNameAddress(host, _) if canonical_host(host).is_some())
    }

    fn learning_epoch(&self) -> u64 {
        self.state.lock().map_or(u64::MAX, |mut state| {
            state.refresh(Instant::now(), &self.stats);
            state.epoch
        })
    }

    fn reset_learning(&self) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        state.advance(Instant::now());
        self.stats.reset();
        true
    }

    fn direct_dns_endpoint(&self) -> Option<SocketAddr> {
        self.allow_direct.then_some(self.dns)
    }

    fn bypass(&self, address: &Address) -> Option<bool> {
        let direct = if self.allow_direct
            && let Some(target) = Target::from_address(address)
            && let Ok(mut state) = self.state.lock()
        {
            let now = Instant::now();
            state.refresh(now, &self.stats);
            if let Some(model) = state.model.as_mut() {
                let before = model.history.entries.len();
                let decision = model.choose(&target, now);
                if model.history.entries.len() != before {
                    self.stats.history_size(model);
                }
                decision
            } else {
                false
            }
        } else {
            false
        };
        self.stats.decision(direct);
        Some(direct)
    }

    fn observe_dns_failure(&self, address: &Address, failure: DnsFailure, epoch: u64) {
        if let Some(target) = Target::from_address(address) {
            self.feedback(epoch, |state, now| {
                self.stats.dns_failures.fetch_add(1, Ordering::Relaxed);
                if self.allow_direct {
                    let model = state.model.get_or_insert_with(State::default);
                    model.dns_failure(&target, failure, now);
                    self.stats.history_size(model);
                }
            });
        }
    }

    fn observe_direct_dial(
        &self,
        address: &Address,
        connected: bool,
        elapsed: Duration,
        epoch: u64,
    ) {
        if let Some(target) = Target::from_address(address) {
            self.feedback(epoch, |state, now| {
                if !connected {
                    self.stats.dial_failures.fetch_add(1, Ordering::Relaxed);
                }
                if self.allow_direct {
                    let model = state.model.get_or_insert_with(State::default);
                    model.direct_dial(&target, connected, elapsed, now);
                    self.stats.history_size(model);
                }
            });
        }
    }

    fn observe_tunnel(
        &self,
        address: &Address,
        direct: bool,
        host: Option<&str>,
        up: u64,
        down: u64,
        epoch: u64,
    ) {
        if let Some(target) = Target::from_address(address) {
            let two_way = up != 0 && down != 0;
            // An observed mismatch is meaningful even if the peer never replies.
            // No observed metadata or missing bytes are not negative rewards.
            let mismatch = host.is_some_and(|name| {
                canonical_host(name).is_none_or(|name| !name.eq_ignore_ascii_case(&target.host))
            });
            self.feedback(epoch, |state, now| {
                if two_way {
                    self.stats.two_way.fetch_add(1, Ordering::Relaxed);
                }
                if mismatch {
                    self.stats.host_mismatches.fetch_add(1, Ordering::Relaxed);
                }
                if (two_way || mismatch) && self.allow_direct {
                    let model = state.model.get_or_insert_with(State::default);
                    model.tunnel(&target, direct, mismatch, now);
                    self.stats.history_size(model);
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(host: &str) -> Target {
        Target::from_address(&Address::DomainNameAddress(host.into(), 443)).unwrap()
    }

    fn proxy_evidence(state: &mut State, target: &Target, now: Instant) {
        for _ in 0..2 {
            state.tunnel(target, false, false, now);
        }
    }

    #[test]
    fn defaults_never_explore_and_resolver_requires_authorization() {
        let settings = Settings {
            enabled: true,
            ..Settings::default()
        };
        let direct = "223.5.5.5:53".parse().unwrap();
        let router = settings.router(direct, None).unwrap();
        let address = Address::DomainNameAddress("example.com".into(), 443);
        for _ in 0..100 {
            router.observe_tunnel(&address, false, None, 10, 10, router.learning_epoch());
            assert_eq!(router.bypass(&address), Some(false));
        }
        assert_eq!(router.direct_dns_endpoint(), None);
        let settings = Settings {
            allow_direct_unknown: true,
            ..settings
        };
        assert_eq!(
            settings.router(direct, None).unwrap().direct_dns_endpoint(),
            Some(direct)
        );
    }

    #[test]
    fn counters_are_aggregate_and_reset_without_retaining_the_model() {
        let stats = Arc::new(LearningStats::default());
        let router = Settings {
            enabled: true,
            allow_direct_unknown: false,
        }
        .router("223.5.5.5:53".parse().unwrap(), Some(stats.clone()))
        .unwrap();
        let address = Address::DomainNameAddress("example.com".into(), 443);
        assert_eq!(router.bypass(&address), Some(false));
        router.observe_dns_failure(&address, DnsFailure::Timeout, router.learning_epoch());
        router.observe_direct_dial(
            &address,
            false,
            Duration::from_secs(1),
            router.learning_epoch(),
        );
        router.observe_tunnel(&address, false, None, 1, 1, router.learning_epoch());
        drop(router);
        assert_eq!(stats.proxy.load(Ordering::Relaxed), 1);
        assert_eq!(stats.dns_failures.load(Ordering::Relaxed), 1);
        assert_eq!(stats.dial_failures.load(Ordering::Relaxed), 1);
        assert_eq!(stats.two_way.load(Ordering::Relaxed), 1);
        stats.reset();
        assert_eq!(stats.proxy.load(Ordering::Relaxed), 0);
        assert_eq!(stats.dns_failures.load(Ordering::Relaxed), 0);
        assert_eq!(stats.dial_failures.load(Ordering::Relaxed), 0);
        assert_eq!(stats.two_way.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn model_allocates_only_for_authorized_feedback() {
        let address = Address::DomainNameAddress("example.com".into(), 443);
        let mut router = Router {
            allow_direct: false,
            dns: "223.5.5.5:53".parse().unwrap(),
            state: Mutex::new(LearningState::default()),
            stats: Arc::new(LearningStats::default()),
        };
        for _ in 0..100 {
            assert_eq!(router.bypass(&address), Some(false));
            router.observe_dns_failure(&address, DnsFailure::Timeout, router.learning_epoch());
            router.observe_direct_dial(
                &address,
                false,
                Duration::from_secs(1),
                router.learning_epoch(),
            );
            router.observe_tunnel(&address, false, None, 1, 1, router.learning_epoch());
        }
        assert!(router.state.lock().unwrap().model.is_none());

        // A fresh authorized router still allocates nothing for cold decisions.
        router.allow_direct = true;
        assert_eq!(router.bypass(&address), Some(false));
        assert!(router.state.lock().unwrap().model.is_none());
        router.observe_tunnel(&address, false, None, 1, 0, router.learning_epoch());
        assert!(router.state.lock().unwrap().model.is_none());
        router.observe_tunnel(&address, false, None, 1, 1, router.learning_epoch());
        assert!(router.state.lock().unwrap().model.is_some());
        assert_eq!(router.bypass(&address), Some(false));
    }

    #[test]
    fn manual_reset_releases_model_history_and_cooldowns() {
        let router = Router {
            allow_direct: true,
            dns: "127.0.0.1:53".parse().unwrap(),
            state: Mutex::new(LearningState::default()),
            stats: Arc::new(LearningStats::default()),
        };
        let address = Address::DomainNameAddress("reset.example.invalid".into(), 443);
        for _ in 0..16 {
            router.observe_tunnel(&address, false, None, 64, 64, router.learning_epoch());
            router.observe_tunnel(&address, true, None, 64, 64, router.learning_epoch());
        }
        assert!(router.state.lock().unwrap().model.is_some());
        assert_eq!(router.stats.history_entries.load(Ordering::Relaxed), 1);
        let epoch = router.learning_epoch();
        assert!(router.reset_learning());
        assert_ne!(router.learning_epoch(), epoch);
        router.observe_dns_failure(&address, DnsFailure::Timeout, epoch);
        router.observe_direct_dial(&address, false, Duration::from_secs(1), epoch);
        router.observe_tunnel(&address, true, None, 64, 64, epoch);
        assert_eq!(router.stats.history_entries.load(Ordering::Relaxed), 0);
        assert!(router.state.lock().unwrap().model.is_none());
        assert_eq!(router.stats.summary(), LearningStats::default().summary());
        assert_eq!(router.bypass(&address), Some(false));
        assert!(router.state.lock().unwrap().model.is_none());
        router.observe_tunnel(&address, false, None, 64, 64, router.learning_epoch());
        assert!(router.state.lock().unwrap().model.is_some());
    }

    #[test]
    fn exact_identity_normalizes_but_ip_and_invalid_names_never_learn() {
        assert_eq!(target("Example.COM."), target("example.com"));
        for name in ["127.0.0.1", "single", "-bad.com", "bad..com", "例子.com"] {
            assert!(Target::from_address(&Address::DomainNameAddress(name.into(), 443)).is_none());
        }
        assert!(
            Target::from_address(&Address::SocketAddress("1.1.1.1:443".parse().unwrap())).is_none()
        );
        let mut other_port = target("example.com");
        other_port.port = 80;
        assert_ne!(other_port, target("example.com"));
    }

    #[test]
    fn observer_eligibility_does_not_change_routing() {
        let router = Settings {
            enabled: true,
            allow_direct_unknown: false,
        }
        .router("127.0.0.1:53".parse().unwrap(), None)
        .unwrap();
        for address in [
            Address::SocketAddress("1.2.3.4:443".parse().unwrap()),
            Address::DomainNameAddress("single".into(), 80),
            Address::DomainNameAddress("bad..example.com".into(), 443),
        ] {
            assert!(!router.observes_tunnel(&address));
            assert_eq!(router.bypass(&address), Some(false));
        }
        let named = Address::DomainNameAddress("Example.COM.".into(), 443);
        assert!(router.observes_tunnel(&named));
        assert_eq!(router.bypass(&named), Some(false));
    }

    #[test]
    fn history_recency_shares_names_and_features_match_sorted_unique_indices() {
        let now = Instant::now();
        let key = target("Example.COM.");
        let mut history = HistoryCache::default();
        history.observe(&key, now);
        let stored = history.entries.keys().next().unwrap();
        assert!(Arc::ptr_eq(&key.host, &stored.host));
        let (_, recent) = history.recency.first().unwrap();
        assert!(Arc::ptr_eq(&stored.host, &recent.host));
        // A fresh lookup has the same canonical identity but a distinct
        // allocation. Recency must retain the stored key, not the lookup.
        let lookup = target("example.com");
        assert!(!Arc::ptr_eq(&lookup.host, &stored.host));
        history
            .touch(&lookup, now + Duration::from_secs(1))
            .unwrap();
        let stored = history.entries.keys().next().unwrap();
        let (_, recent) = history.recency.first().unwrap();
        assert!(Arc::ptr_eq(&stored.host, &recent.host));
        // Compare to the previous heap-vector calculation over many inputs,
        // including feature-hash collisions.
        for index in 0..10_000 {
            let key = target(&format!("{index}.example.com"));
            let feature = |tag, value: &[u8]| 1 + (hash(tag, value) as usize % (DIMENSIONS - 1));
            let mut expected = vec![
                0,
                feature(1, key.host.as_bytes()),
                feature(2, b"example.com"),
                feature(3, b"com"),
                feature(4, &key.port.to_be_bytes()),
                feature(5, &[3]),
            ];
            expected.sort_unstable();
            expected.dedup();
            assert_eq!(key.features(&mut [0; 6]), expected.as_slice());
        }
    }

    #[test]
    fn exploration_requires_evidence_and_is_rate_limited() {
        let now = Instant::now();
        let mut state = State::default();
        let a = target("a.example.com");
        let b = target("b.example.com");
        assert!(!state.choose(&a, now));
        proxy_evidence(&mut state, &a, now);
        proxy_evidence(&mut state, &b, now);
        assert!(state.choose(&a, now));
        assert!(!state.choose(&a, now));
        assert!(!state.choose(&b, now));
        assert!(state.choose(&b, now + GLOBAL_PROBE_INTERVAL));
        assert!(!state.choose(&a, now + GLOBAL_PROBE_INTERVAL * 2));
        assert!(state.choose(&a, now + TARGET_PROBE_INTERVAL));
    }

    #[test]
    fn bounded_weak_evidence_and_latency_are_used_without_double_counting() {
        let now = Instant::now();
        let mut state = State::default();
        let key = target("example.com");
        proxy_evidence(&mut state, &key, now);
        for _ in 0..8 {
            state.tunnel(&key, true, false, now);
        }
        assert!(state.history.entries[&key].direct.proven());
        assert_eq!(state.history.entries[&key].direct.count(), 8.0);
        assert!(state.choose(&key, now));
        state.direct_dial(&key, true, Duration::from_millis(100), now);
        state.direct_dial(&key, true, Duration::from_millis(200), now);
        assert!((state.history.entries[&key].dial_ms.unwrap() - 120.0).abs() < 0.01);
        assert_eq!(state.history.entries[&key].direct.count(), 8.0);
        state.direct_dial(&key, false, Duration::from_millis(1000), now);
        assert!(!state.choose(&key, now));
        assert_eq!(state.history.entries[&key].direct.count(), 9.0);
    }

    #[test]
    fn dns_and_host_restrictions_do_not_train_transport() {
        let now = Instant::now();
        let mut state = State::default();
        let key = target("example.com");
        proxy_evidence(&mut state, &key, now);
        state.dns_failure(&key, DnsFailure::PolicyFiltered, now);
        let blocked = state.history.entries[&key].blocked_until;
        state.dns_failure(&key, DnsFailure::Busy, now);
        assert_eq!(state.history.entries[&key].blocked_until, blocked);
        assert_eq!(state.direct.predict(key.features(&mut [0; 6])), 0.5);
        assert_eq!(state.history.entries[&key].direct.count(), 0.0);
        assert!(!state.choose(&key, now));
        state.tunnel(&key, true, true, now);
        assert_eq!(state.history.entries[&key].direct.count(), 0.0);
        assert!(!state.choose(&key, now + Duration::from_secs(60)));
    }

    #[test]
    fn one_way_mismatch_restricts_learning_without_transport_reward() {
        let router = Router {
            allow_direct: true,
            dns: "127.0.0.1:53".parse().unwrap(),
            state: Mutex::new(LearningState::default()),
            stats: Arc::new(LearningStats::default()),
        };
        let address = Address::DomainNameAddress("example.com".into(), 80);
        router.observe_tunnel(
            &address,
            false,
            Some("EXAMPLE.COM"),
            100,
            0,
            router.learning_epoch(),
        );
        assert!(router.state.lock().unwrap().model.is_none());
        router.observe_tunnel(
            &address,
            true,
            Some("other.example.com"),
            100,
            0,
            router.learning_epoch(),
        );
        let target = Target::from_address(&address).unwrap();
        let state = router.state.lock().unwrap();
        let state = state.model.as_ref().unwrap();
        assert!(state.history.entries[&target].blocked(Instant::now()));
        assert_eq!(state.history.entries[&target].direct.count(), 0.0);
        assert_eq!(state.direct.predict(target.features(&mut [0; 6])), 0.5);
        assert_eq!(router.stats.two_way.load(Ordering::Relaxed), 0);
        assert_eq!(router.stats.host_mismatches.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn lru_evicts_one_entry_and_reads_do_not_extend_ttl() {
        let now = Instant::now();
        let mut cache = HistoryCache::default();
        let keep = target("keep.example.com");
        cache.observe(&keep, now);
        for n in 0..MAX_HISTORY - 1 {
            cache.observe(&target(&format!("{n}.example.com")), now);
        }
        cache.touch(&keep, now + Duration::from_secs(1)).unwrap();
        cache.observe(&target("new.example.com"), now + Duration::from_secs(2));
        assert_eq!(cache.entries.len(), MAX_HISTORY);
        assert_eq!(cache.recency.len(), MAX_HISTORY);
        assert!(cache.entries.contains_key(&keep));
        assert!(cache.touch(&keep, now + HISTORY_TTL).is_none());
    }

    #[test]
    fn epoch_expiry_discards_stale_feedback_and_releases_model() {
        let router = Router {
            allow_direct: true,
            dns: "127.0.0.1:53".parse().unwrap(),
            state: Mutex::new(LearningState::default()),
            stats: Arc::new(LearningStats::default()),
        };
        let address = Address::DomainNameAddress("example.com".into(), 443);
        let old_epoch = router.learning_epoch();
        router.observe_tunnel(&address, false, None, 64, 64, old_epoch);
        router.observe_tunnel(&address, false, None, 64, 64, old_epoch);
        assert_eq!(router.bypass(&address), Some(true));
        // Expire the period without sleeping or a new route decision.
        {
            let mut state = router.state.lock().unwrap();
            let boundary = state.started + HISTORY_TTL;
            state.refresh(boundary, &router.stats);
        }
        router.observe_tunnel(&address, true, None, 64, 64, old_epoch);
        assert!(router.state.lock().unwrap().model.is_none());
        assert_eq!(router.stats.history_entries.load(Ordering::Relaxed), 0);
        assert_eq!(router.stats.two_way.load(Ordering::Relaxed), 2);
        let current_epoch = router.learning_epoch();
        assert_ne!(old_epoch, current_epoch);
        router.observe_dns_failure(&address, DnsFailure::Timeout, old_epoch);
        router.observe_direct_dial(&address, false, Duration::from_secs(1), old_epoch);
        router.observe_tunnel(&address, true, Some("other.example.com"), 64, 0, old_epoch);
        assert!(router.state.lock().unwrap().model.is_none());
        assert_eq!(router.stats.dns_failures.load(Ordering::Relaxed), 0);
        assert_eq!(router.stats.dial_failures.load(Ordering::Relaxed), 0);
        assert_eq!(router.stats.host_mismatches.load(Ordering::Relaxed), 0);
        assert_eq!(router.bypass(&address), Some(false));
        router.observe_tunnel(&address, false, None, 64, 64, current_epoch);
        assert_eq!(router.bypass(&address), Some(false));
        router.observe_tunnel(&address, false, None, 64, 64, current_epoch);
        assert_eq!(router.bypass(&address), Some(true));
    }

    #[test]
    fn cold_period_expires_without_allocating_model() {
        let router = Router {
            allow_direct: true,
            dns: "127.0.0.1:53".parse().unwrap(),
            state: Mutex::new(LearningState::default()),
            stats: Arc::new(LearningStats::default()),
        };
        let address = Address::DomainNameAddress("cold.example.com".into(), 443);
        let old_epoch = router.learning_epoch();
        {
            let mut state = router.state.lock().unwrap();
            let boundary = state.started + HISTORY_TTL;
            state.refresh(boundary, &router.stats);
        }
        router.observe_dns_failure(&address, DnsFailure::Timeout, old_epoch);
        assert!(router.state.lock().unwrap().model.is_none());
        assert_eq!(router.stats.dns_failures.load(Ordering::Relaxed), 0);
        let current_epoch = router.learning_epoch();
        assert_ne!(old_epoch, current_epoch);
        router.observe_direct_dial(&address, true, Duration::from_millis(10), current_epoch);
        assert!(router.state.lock().unwrap().model.is_some());
    }

    fn measure_decisions(label: &str, expected: bool, mut operation: impl FnMut() -> bool) {
        const SAMPLES: usize = 20_000;
        for _ in 0..2_000 {
            assert_eq!(std::hint::black_box(operation()), expected);
        }
        let mut samples = Vec::with_capacity(SAMPLES);
        for _ in 0..SAMPLES {
            let started = Instant::now();
            let decision = std::hint::black_box(operation());
            let elapsed = started.elapsed().as_nanos();
            assert_eq!(decision, expected);
            samples.push(elapsed);
        }
        samples.sort_unstable();
        let percentile = |percent: usize| samples[(SAMPLES * percent).div_ceil(100) - 1];
        println!(
            "route_latency case={label} samples={SAMPLES} p50_ns={} p95_ns={} p99_ns={} max_ns={}",
            percentile(50),
            percentile(95),
            percentile(99),
            samples[SAMPLES - 1],
        );
    }

    // Run explicitly in an optimized test binary. Timings include the clock,
    // normalization, locking and recency updates where applicable; no DNS or I/O.
    #[test]
    #[ignore = "release-only routing microbenchmark; run with --ignored --nocapture"]
    fn route_latency_benchmark() {
        let address = Address::DomainNameAddress("known.example.invalid".into(), 443);
        let router = Router {
            allow_direct: false,
            dns: "127.0.0.1:53".parse().unwrap(),
            state: Mutex::new(LearningState::default()),
            stats: Arc::new(LearningStats::default()),
        };
        measure_decisions("clock_floor", false, || std::hint::black_box(false));
        measure_decisions("exploration_disabled", false, || {
            router.bypass(std::hint::black_box(&address)).unwrap()
        });
        let router = Router {
            allow_direct: true,
            ..router
        };
        measure_decisions("cold_no_model", false, || {
            router.bypass(std::hint::black_box(&address)).unwrap()
        });
        // Populate the maximum retained history, including a proven destination.
        // Synthetic callbacks exercise the same learner without external traffic.
        for index in 0..MAX_HISTORY - 1 {
            let target = Address::DomainNameAddress(format!("{index}.example.invalid"), 443);
            router.observe_tunnel(&target, false, None, 64, 64, router.learning_epoch());
        }
        for _ in 0..2 {
            router.observe_tunnel(&address, false, None, 64, 64, router.learning_epoch());
        }
        for _ in 0..8 {
            router.observe_tunnel(&address, true, None, 64, 64, router.learning_epoch());
        }
        assert_eq!(
            router
                .state
                .lock()
                .unwrap()
                .model
                .as_ref()
                .unwrap()
                .history
                .entries
                .len(),
            MAX_HISTORY
        );
        // The model has seen many unrelated proxy samples. Measure the actual
        // stable decision rather than assuming a synthetic reward forces Direct.
        let expected = router.bypass(&address).unwrap();
        assert_eq!(
            router.stats.history_entries.load(Ordering::Relaxed),
            MAX_HISTORY as u64
        );
        println!("route_latency full_history_entries={MAX_HISTORY} known_direct={expected}");
        measure_decisions("full_history_known", expected, || {
            router.bypass(std::hint::black_box(&address)).unwrap()
        });
        let unknown = Address::DomainNameAddress("unknown.example.invalid".into(), 443);
        measure_decisions("full_history_miss", false, || {
            router.bypass(std::hint::black_box(&unknown)).unwrap()
        });

        // Measure the exact history cache operation including recency maintenance,
        // separately from domain normalization and the complete decision.
        let target = Target::from_address(&address).unwrap();
        let mut state = router.state.lock().unwrap();
        let history = &mut state.model.as_mut().unwrap().history;
        measure_decisions("history_cache_touch", true, || {
            history
                .touch(std::hint::black_box(&target), Instant::now())
                .is_some()
        });
    }

    #[test]
    fn model_optimizer_is_bounded_and_learns_weak_reward() {
        let mut model = Model::default();
        let features = [0, 1, 2, 3];
        for _ in 0..100 {
            model.update(&features, WEAK_SUCCESS);
        }
        assert!(model.predict(&features) > 0.65);
        assert_eq!(model.weights.len() + model.squared_gradients.len(), 8192);
        let mut evidence = Evidence::default();
        for _ in 0..1000 {
            evidence.update(WEAK_SUCCESS);
        }
        assert!(evidence.count() <= 33.0);
    }
}
