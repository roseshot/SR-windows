//! Bounded, advisory DNS provenance. An IP is never proof of a domain identity.
use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, Instant},
};

use hickory_resolver::proto::rr::Name;

const CAPACITY: usize = 4096;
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
}

impl Provenance {
    pub(crate) fn observe(&mut self, ip: IpAddr, name: &Name, proxy: bool, ttl: u32, now: Instant) {
        if ttl == 0 {
            return;
        }
        let expires = now + Duration::from_secs(u64::from(ttl).min(MAX_TTL));
        if let Some(entry) = self.entries.get_mut(&ip)
            && entry.expires > now
        {
            entry.ambiguous |= entry.name != *name || entry.proxy != proxy;
            entry.proxy |= proxy;
            entry.expires = entry.expires.max(expires);
            return;
        }
        if self.entries.len() >= CAPACITY {
            self.entries.retain(|_, entry| entry.expires > now);
        }
        if self.entries.len() < CAPACITY {
            self.entries.insert(
                ip,
                Entry {
                    name: name.clone(),
                    proxy,
                    ambiguous: false,
                    expires,
                },
            );
        }
    }

    pub(crate) fn requires_proxy(&self, ip: IpAddr, now: Instant) -> bool {
        self.entries
            .get(&ip)
            .is_some_and(|entry| entry.expires > now && (entry.proxy || entry.ambiguous))
    }

    #[cfg(test)]
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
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
    fn zero_ttl_and_capacity_are_bounded() {
        let mut cache = Provenance::default();
        let now = Instant::now();
        let name = Name::from_ascii("a.example.").unwrap();
        let ip = "192.0.2.1".parse().unwrap();
        cache.observe(ip, &name, true, 0, now);
        assert!(!cache.requires_proxy(ip, now));
        for n in 0..(CAPACITY + 10) {
            cache.observe(
                std::net::Ipv4Addr::from(n as u32).into(),
                &name,
                true,
                60,
                now,
            );
        }
        assert_eq!(cache.entries.len(), CAPACITY);
    }
}
