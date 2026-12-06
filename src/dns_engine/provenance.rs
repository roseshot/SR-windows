//! TTL-managed, advisory DNS provenance. An IP is never proof of a domain identity.
use std::{
    collections::{BTreeSet, HashMap},
    net::IpAddr,
    time::{Duration, Instant},
};

use hickory_resolver::proto::rr::Name;

const MAX_TTL: u64 = 300;

struct Entry {
    name: Name,
    proxy: bool,
    ambiguous: bool,
    expires: Instant,
}

/// Conservative IP hints for the native routing engine. Shared addresses must never
/// authorize direct access. No reverse mapping or target rewriting is exposed.
#[derive(Default)]
pub(crate) struct Provenance {
    entries: HashMap<IpAddr, Entry>,
    // Exactly one expiration index entry per IP. Updating a live observation
    // replaces its deadline instead of accumulating stale timer entries.
    expiry: BTreeSet<(Instant, IpAddr)>,
}

impl Provenance {
    fn expire(&mut self, now: Instant) {
        while let Some(&(expires, ip)) = self.expiry.first() {
            if expires > now {
                break;
            }
            self.expiry.pop_first();
            self.entries.remove(&ip);
        }
    }

    pub(crate) fn observe(&mut self, ip: IpAddr, name: &Name, proxy: bool, ttl: u32, now: Instant) {
        self.expire(now);
        if ttl == 0 {
            return;
        }
        let expires = now + Duration::from_secs(u64::from(ttl).min(MAX_TTL));
        if let Some(entry) = self.entries.get_mut(&ip) {
            entry.ambiguous |= entry.name != *name || entry.proxy != proxy;
            entry.proxy |= proxy;
            if expires > entry.expires {
                self.expiry.remove(&(entry.expires, ip));
                entry.expires = expires;
                self.expiry.insert((expires, ip));
            }
            return;
        }
        // Valid observations are not discarded at an arbitrary entry count.
        self.entries.insert(
            ip,
            Entry {
                name: name.clone(),
                proxy,
                ambiguous: false,
                expires,
            },
        );
        self.expiry.insert((expires, ip));
    }

    pub(crate) fn requires_proxy(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.expire(now);
        self.entries
            .get(&ip)
            .is_some_and(|entry| entry.proxy || entry.ambiguous)
    }

    #[cfg(test)]
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.expiry.clear();
    }
}

#[cfg(test)]
mod provenance_tests {
    use super::*;

    #[test]
    fn shared_ip_never_promotes_direct_and_conflicts_expire() {
        let mut cache = Provenance::default();
        let now = Instant::now();
        let ip = "192.0.2.1".parse().unwrap();
        let a = Name::from_ascii("a.example.").unwrap();
        let b = Name::from_ascii("b.example.").unwrap();
        cache.observe(ip, &a, false, 10, now);
        assert!(!cache.requires_proxy(ip, now));
        cache.observe(ip, &b, false, 20, now);
        assert!(cache.requires_proxy(ip, now));
        cache.observe(ip, &a, false, 1, now);
        assert!(cache.requires_proxy(ip, now + Duration::from_secs(19)));
        assert!(!cache.requires_proxy(ip, now + Duration::from_secs(20)));
        cache.observe(ip, &a, true, 30, now + Duration::from_secs(21));
        assert!(cache.requires_proxy(ip, now + Duration::from_secs(22)));
        cache.clear();
        assert!(!cache.requires_proxy(ip, now + Duration::from_secs(22)));
    }

    #[test]
    fn live_observations_are_retained_past_the_former_capacity() {
        let mut cache = Provenance::default();
        let now = Instant::now();
        let name = Name::from_ascii("a.example.").unwrap();
        let ip = "192.0.2.1".parse().unwrap();
        cache.observe(ip, &name, true, 0, now);
        assert!(!cache.requires_proxy(ip, now));
        for n in 0..5000u32 {
            let ip = std::net::Ipv4Addr::from(n).into();
            cache.observe(ip, &name, true, 60, now);
            assert!(cache.requires_proxy(ip, now));
        }
        assert_eq!(cache.entries.len(), 5000);
        assert_eq!(cache.expiry.len(), 5000);
        assert!(!cache.requires_proxy(ip, now + Duration::from_secs(60)));
        assert!(cache.entries.is_empty());
        assert!(cache.expiry.is_empty());
    }

    #[test]
    fn refreshed_deadline_replaces_expiration_index_entry() {
        let mut cache = Provenance::default();
        let now = Instant::now();
        let name = Name::from_ascii("a.example.").unwrap();
        let ip = "192.0.2.1".parse().unwrap();
        cache.observe(ip, &name, true, 10, now);
        cache.observe(ip, &name, false, 60, now + Duration::from_secs(1));
        assert_eq!(cache.expiry.len(), 1);
        assert!(cache.requires_proxy(ip, now + Duration::from_secs(10)));
        assert!(!cache.requires_proxy(ip, now + Duration::from_secs(61)));
        cache.observe(ip, &name, false, 600, now + Duration::from_secs(62));
        assert_eq!(cache.expiry.len(), 1);
        assert_eq!(
            cache.expiry.first(),
            Some(&(now + Duration::from_secs(362), ip))
        );
        cache.clear();
        assert!(cache.entries.is_empty());
        assert!(cache.expiry.is_empty());
    }
}
