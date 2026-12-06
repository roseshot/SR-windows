//! Optional CN IP membership for explicitly direct domain destinations.

use std::fs::File;
use std::io::BufReader;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use prost::Message;
use shadowsocks::relay::Address;
use shadowsocks_service::local::adaptive::{
    AdaptiveRouter, CandidateCacheEvent, DnsFailure, RouteDecision,
};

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
    v4: Vec<(u128, u128)>,
    v6: Vec<(u128, u128)>,
}

fn insert_range(
    ranges: &mut Vec<(u128, u128)>,
    address: u128,
    prefix: u32,
    bits: u32,
) -> Result<(), String> {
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
    ranges.push((first, first | host_mask));
    Ok(())
}

fn merge(ranges: &mut Vec<(u128, u128)>) {
    ranges.sort_unstable();
    let mut used = 0usize;
    for index in 0..ranges.len() {
        let (first, last) = ranges[index];
        if used > 0 && first <= ranges[used - 1].1.saturating_add(1) {
            ranges[used - 1].1 = ranges[used - 1].1.max(last);
        } else {
            ranges[used] = (first, last);
            used += 1;
        }
    }
    ranges.truncate(used);
    ranges.shrink_to_fit();
}

fn contains(ranges: &[(u128, u128)], address: u128) -> bool {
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
                        insert_range(&mut china.v4, u128::from(ip), cidr.prefix, 32)?;
                    }
                    16 => {
                        let ip = u128::from_be_bytes(cidr.ip.try_into().unwrap());
                        insert_range(&mut china.v6, ip, cidr.prefix, 128)?;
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
        merge(&mut china.v4);
        merge(&mut china.v6);
        Ok(china)
    }

    fn matches(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => contains(&self.v4, u128::from(u32::from(ip))),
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
        let file = File::open(directory.join("geoip.dat"))
            .map_err(|_| "Missing geoip.dat. Update routing databases first.")?;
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
