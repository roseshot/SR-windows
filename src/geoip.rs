//! Optional CN IP membership for explicitly direct domain destinations.

use std::fs::File;
use std::io::BufReader;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use crate::route_policy::{AdaptiveRouter, CandidateCacheEvent, DnsFailure, RouteDecision};
use prost::Message;
use shadowsocks::relay::Address;

use crate::route_stats::RouteStats;

#[derive(Clone, PartialEq, Message)]
struct Header {
    #[prost(string, tag = "1")]
    code: String,
}

#[derive(Clone, PartialEq, Message)]
struct Entry {
    #[prost(string, tag = "1")]
    code: String,
    #[prost(message, repeated, tag = "2")]
    cidr: Vec<Cidr>,
    #[prost(bool, tag = "3")]
    inverse_match: bool,
}

#[derive(Clone, PartialEq, Message)]
struct Cidr {
    #[prost(bytes = "vec", tag = "1")]
    ip: Vec<u8>,
    #[prost(uint32, tag = "2")]
    prefix: u32,
}

#[derive(Default)]
struct China {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

fn range(address: u128, prefix: u32, bits: u32) -> Result<(u128, u128), String> {
    if prefix > bits {
        return Err("Invalid GeoIP prefix.".into());
    }
    let host_bits = bits - prefix;
    let host_mask = if host_bits == 128 {
        u128::MAX
    } else {
        (1u128 << host_bits) - 1
    };
    let first = address & !host_mask;
    Ok((first, first | host_mask))
}

fn merge<T: Copy + Ord>(ranges: &mut Vec<(T, T)>, successor: impl Fn(T) -> T) {
    ranges.sort_unstable();
    let mut used = 0usize;
    for index in 0..ranges.len() {
        let (first, last) = ranges[index];
        if used > 0 && first <= successor(ranges[used - 1].1) {
            ranges[used - 1].1 = ranges[used - 1].1.max(last);
        } else {
            ranges[used] = (first, last);
            used += 1;
        }
    }
    ranges.truncate(used);
    ranges.shrink_to_fit();
}

fn contains<T: Copy + Ord>(ranges: &[(T, T)], address: T) -> bool {
    let index = ranges.partition_point(|&(first, _)| first <= address);
    index > 0 && address <= ranges[index - 1].1
}

impl China {
    fn decode(input: impl std::io::Read) -> Result<Self, String> {
        let mut china = Self::default();
        let mut found = false;
        crate::routing::visit_entries(input, |bytes| {
            let header = Header::decode(bytes).map_err(|_| "Invalid GeoIP category.")?;
            if found || !header.code.eq_ignore_ascii_case("CN") {
                return Ok(());
            }
            let entry = Entry::decode(bytes).map_err(|_| "Invalid CN GeoIP category.")?;
            if entry.inverse_match || entry.cidr.is_empty() || entry.cidr.len() > 100_000 {
                return Err("Unsupported or oversized CN GeoIP category.".into());
            }
            for cidr in entry.cidr {
                match cidr.ip.len() {
                    4 => {
                        let ip = u32::from_be_bytes(cidr.ip.try_into().unwrap());
                        let (first, last) = range(u128::from(ip), cidr.prefix, 32)?;
                        china.v4.push((first as u32, last as u32));
                    }
                    16 => {
                        let ip = u128::from_be_bytes(cidr.ip.try_into().unwrap());
                        china.v6.push(range(ip, cidr.prefix, 128)?);
                    }
                    _ => return Err("Invalid GeoIP address length.".into()),
                }
            }
            found = true;
            Ok(())
        })?;
        if !found {
            return Err("GeoIP database has no CN category.".into());
        }
        merge(&mut china.v4, |last| last.saturating_add(1));
        merge(&mut china.v6, |last| last.saturating_add(1));
        Ok(china)
    }

    fn matches(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => contains(&self.v4, u32::from(ip)),
            IpAddr::V6(ip) => contains(&self.v6, u128::from(ip)),
        }
    }
}

pub fn validate_data(bytes: &[u8]) -> Result<(), String> {
    China::decode(bytes).map(|_| ())
}

struct Policy {
    china: Option<China>,
    dns: Option<SocketAddr>,
    inner: Option<Arc<dyn AdaptiveRouter>>,
    stats: Arc<RouteStats>,
}

impl AdaptiveRouter for Policy {
    fn adaptive_enabled(&self) -> bool {
        self.inner.is_some()
    }

    fn observes_tunnel(&self, address: &Address) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|inner| inner.observes_tunnel(address))
    }

    fn bypass(&self, address: &Address) -> Option<bool> {
        self.inner.as_ref()?.bypass(address)
    }

    fn direct_dns_endpoint(&self) -> Option<SocketAddr> {
        self.inner.as_ref()?.direct_dns_endpoint()
    }

    fn explicit_direct_dns_endpoint(&self) -> Option<SocketAddr> {
        self.dns
    }

    fn explicit_direct_allows_local(&self) -> bool {
        self.china.is_none()
    }

    fn explicit_direct_ip_bypassed(&self, ip: IpAddr) -> bool {
        self.china.as_ref().is_none_or(|china| china.matches(ip))
    }

    fn observe_route(&self, decision: RouteDecision) {
        self.stats.route(decision);
    }

    fn observe_candidate_cache(&self, event: CandidateCacheEvent) {
        self.stats.cache(event);
    }

    fn observe_dns_source(&self, proxy: bool) {
        self.stats.dns_source(proxy);
    }

    fn observe_candidate_rejection(&self) {
        self.stats.reject();
    }

    fn observe_quic_initial(&self, address: &Address, direct: bool, host: Option<&str>) {
        let mismatch = match (address, host) {
            (Address::DomainNameAddress(target, _), Some(host)) => {
                !target.trim_end_matches('.').eq_ignore_ascii_case(host)
            }
            _ => false,
        };
        self.stats.quic_initial(direct, host.is_some(), mismatch);
    }

    fn learning_epoch(&self) -> u64 {
        self.inner
            .as_ref()
            .map_or(0, |inner| inner.learning_epoch())
    }

    fn reset_learning(&self) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|inner| inner.reset_learning())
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
        if let Some(inner) = &self.inner {
            inner.observe_tunnel(address, direct, host, up, down, epoch);
        }
    }

    fn observe_dns_failure(&self, address: &Address, failure: DnsFailure, epoch: u64) {
        if let Some(inner) = &self.inner {
            inner.observe_dns_failure(address, failure, epoch);
        }
    }

    fn observe_direct_dial(
        &self,
        address: &Address,
        connected: bool,
        elapsed: std::time::Duration,
        epoch: u64,
    ) {
        if let Some(inner) = &self.inner {
            inner.observe_direct_dial(address, connected, elapsed, epoch);
        }
    }
}

pub fn wrap(
    dns: Option<SocketAddr>,
    inner: Option<Arc<dyn AdaptiveRouter>>,
    use_geoip: bool,
    stats: Arc<RouteStats>,
) -> Result<Arc<dyn AdaptiveRouter>, String> {
    let china = if use_geoip {
        let directory = crate::resources::active(&crate::resources::root()?)?;
        let file = File::open(directory.join("geoip-only-cn-private.dat"))
            .map_err(|_| "Missing geoip-only-cn-private.dat. Update routing databases first.")?;
        Some(China::decode(BufReader::new(file))?)
    } else {
        None
    };
    Ok(Arc::new(Policy {
        china,
        dns,
        inner,
        stats,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, PartialEq, Message)]
    struct List {
        #[prost(message, repeated, tag = "1")]
        entry: Vec<Entry>,
    }

    #[test]
    fn cn_only_ipv4_ipv6_membership() {
        let list = List {
            entry: vec![Entry {
                code: "CN".into(),
                cidr: vec![
                    Cidr {
                        ip: vec![1, 2, 0, 0],
                        prefix: 16,
                    },
                    Cidr {
                        ip: "2400:3200::"
                            .parse::<std::net::Ipv6Addr>()
                            .unwrap()
                            .octets()
                            .to_vec(),
                        prefix: 32,
                    },
                ],
                inverse_match: false,
            }],
        };
        let china = China::decode(list.encode_to_vec().as_slice()).unwrap();
        assert!(china.matches("1.2.3.4".parse().unwrap()));
        assert!(!china.matches("1.3.0.0".parse().unwrap()));
        assert!(china.matches("2400:3200::1".parse().unwrap()));
        assert!(!china.matches("2400:3201::1".parse().unwrap()));
    }

    #[test]
    fn compact_ranges_merge_and_match_at_address_boundaries() {
        let mut v4 = vec![(u32::MAX, u32::MAX), (4, 7), (0, 3), (6, 9)];
        merge(&mut v4, |last| last.saturating_add(1));
        assert_eq!(v4, vec![(0, 9), (u32::MAX, u32::MAX)]);
        for value in [0, 3, 4, 9, u32::MAX] {
            assert!(contains(&v4, value));
        }
        for value in [10, u32::MAX - 1] {
            assert!(!contains(&v4, value));
        }
        assert!(!contains::<u32>(&[], 0));

        let mut v6 = vec![(u128::MAX, u128::MAX), (0, 1), (2, 3)];
        merge(&mut v6, |last| last.saturating_add(1));
        assert_eq!(v6, vec![(0, 3), (u128::MAX, u128::MAX)]);
        assert!(contains(&v6, u128::MAX));
        assert!(!contains(&v6, 4));
        assert_eq!(range(1, 0, 32).unwrap(), (0, u128::from(u32::MAX)));
        assert_eq!(range(1, 0, 128).unwrap(), (0, u128::MAX));
        assert_eq!(range(u128::MAX, 128, 128).unwrap(), (u128::MAX, u128::MAX));
        assert!(range(1, 129, 128).is_err());
    }

    #[test]
    fn rejects_invalid_prefix_missing_cn_and_inverse() {
        for (code, prefix, inverse_match) in
            [("US", 24, false), ("CN", 33, false), ("CN", 24, true)]
        {
            let list = List {
                entry: vec![Entry {
                    code: code.into(),
                    cidr: vec![Cidr {
                        ip: vec![1, 2, 3, 0],
                        prefix,
                    }],
                    inverse_match,
                }],
            };
            assert!(China::decode(list.encode_to_vec().as_slice()).is_err());
        }
    }
}
