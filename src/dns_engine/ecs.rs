//! Independent EDNS Client Subnet settings for each resolver.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hickory_resolver::proto::rr::rdata::opt::ClientSubnet;

/// Independently configured EDNS client subnets for each DNS source.
/// Empty settings add no ECS option; no subnet discovery is performed.
#[derive(Clone, Copy, Debug, Default)]
pub struct DnsEcs {
    pub(crate) direct: Option<ClientSubnet>,
    pub(crate) proxy: Option<ClientSubnet>,
}

impl DnsEcs {
    pub fn parse(direct: &str, proxy: &str) -> Result<Self, &'static str> {
        Ok(Self {
            direct: parse_subnet(direct)
                .map_err(|_| "Direct DNS ECS must be an IPv4 or IPv6 CIDR.")?,
            proxy: parse_subnet(proxy)
                .map_err(|_| "Proxy DNS ECS must be an IPv4 or IPv6 CIDR.")?,
        })
    }
}

fn parse_subnet(value: &str) -> Result<Option<ClientSubnet>, ()> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let subnet: ClientSubnet = value.parse().map_err(|_| ())?;
    let prefix = subnet.source_prefix();
    // RFC 7871 requires unused low bits in the final address byte to be zero.
    let address = match subnet.addr() {
        IpAddr::V4(ip) => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(ip) & mask))
        }
        IpAddr::V6(ip) => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(ip) & mask))
        }
    };
    Ok(Some(ClientSubnet::new(address, prefix, 0)))
}

#[cfg(test)]
mod ecs_tests {
    use super::*;

    #[test]
    fn independent_subnets_are_validated_and_masked() {
        let ecs = DnsEcs::parse("192.0.2.255/25", "2001:db8:ffff:ffff::1/57").unwrap();
        let direct = ecs.direct.unwrap();
        let proxy = ecs.proxy.unwrap();
        assert_eq!(direct.addr(), "192.0.2.128".parse::<IpAddr>().unwrap());
        assert_eq!(direct.source_prefix(), 25);
        assert_eq!(
            proxy.addr(),
            "2001:db8:ffff:ff80::".parse::<IpAddr>().unwrap()
        );
        assert_eq!(proxy.source_prefix(), 57);
        assert_eq!(proxy.scope_prefix(), 0);
        assert!(DnsEcs::parse("", "2001:db8::/56").unwrap().direct.is_none());
        assert!(DnsEcs::parse("192.0.2.0/24", "").unwrap().proxy.is_none());
        assert_eq!(
            DnsEcs::parse("192.0.2.1/0", "")
                .unwrap()
                .direct
                .unwrap()
                .addr(),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        );
        for invalid in [
            "auto",
            "192.0.2.1",
            "192.0.2.1/33",
            "2001:db8::/129",
            "invalid/24",
        ] {
            assert!(DnsEcs::parse(invalid, "").is_err());
            assert!(DnsEcs::parse("", invalid).is_err());
        }
    }
}
