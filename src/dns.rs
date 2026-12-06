//! Configure generation-owned DNS without changing system DNS.

use std::net::SocketAddr;

use crate::dns_engine::DnsEcs;
use serde::{Deserialize, Serialize};
use shadowsocks_service::{
    config::{Config, DnsConfig},
    local::dns::NameServerAddr,
};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub enabled: bool,
    pub port: u16,
    pub direct: SocketAddr,
    pub remote: SocketAddr,
    #[serde(default)]
    pub direct_ecs: String,
    #[serde(default)]
    pub proxy_ecs: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 1053,
            direct: SocketAddr::from(([223, 5, 5, 5], 53)),
            remote: SocketAddr::from(([1, 1, 1, 1], 53)),
            direct_ecs: String::new(),
            proxy_ecs: String::new(),
        }
    }
}

impl Settings {
    pub fn ecs(&self) -> Result<DnsEcs, String> {
        DnsEcs::parse(&self.direct_ecs, &self.proxy_ecs).map_err(str::to_owned)
    }

    pub fn validate(&self, socks: u16, http: u16) -> Result<(), String> {
        if self.enabled && (self.port == 0 || self.port == socks || self.port == http) {
            return Err("DNS listener must use a distinct, nonzero port.".into());
        }
        for address in [self.direct, self.remote] {
            if address.port() == 0 || address.ip().is_unspecified() {
                return Err("Invalid DNS endpoint.".into());
            }
        }
        if self.direct.ip().is_loopback()
            && (self.direct.port() == socks
                || self.direct.port() == http
                || (self.enabled && self.direct.port() == self.port))
        {
            return Err("Direct DNS endpoint would loop back to a local listener.".into());
        }
        self.ecs()?;
        Ok(())
    }

    pub fn apply(&self, config: &mut Config, socks: u16, http: u16) -> Result<(), String> {
        self.validate(socks, http)?;
        // One configured direct resolver for named connections, bootstrap and DNS relay.
        // The listener toggle does not select a different resolver.
        config.dns = DnsConfig::LocalDns(NameServerAddr::SocketAddr(self.direct));
        // The native generation binds the optional loopback frontend itself.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shadowsocks_service::config::ConfigType;

    #[test]
    fn rejects_conflicting_ports_and_recursive_endpoints() {
        let mut settings = Settings {
            enabled: true,
            port: 1080,
            ..Settings::default()
        };
        assert!(settings.validate(1080, 1081).is_err());
        settings.port = 1053;
        settings.direct = "127.0.0.1:1053".parse().unwrap();
        assert!(settings.validate(1080, 1081).is_err());
        settings.direct = "[::1]:53".parse().unwrap();
        assert!(settings.validate(1080, 1081).is_ok());
    }

    #[test]
    fn validates_each_ecs_even_with_relay_disabled() {
        let mut settings = Settings {
            direct_ecs: "192.0.2.0/24".into(),
            proxy_ecs: "2001:db8::/56".into(),
            ..Settings::default()
        };
        assert!(settings.validate(1080, 1081).is_ok());
        settings.proxy_ecs = "2001:db8::/129".into();
        assert!(settings.validate(1080, 1081).is_err());
        settings.proxy_ecs.clear();
        settings.direct_ecs = "192.0.2.1".into();
        assert!(settings.validate(1080, 1081).is_err());
    }

    #[test]
    fn loopback_toggle_does_not_add_an_official_dns_listener() {
        let mut config = Config::new(ConfigType::Local);
        let settings = Settings {
            enabled: true,
            ..Settings::default()
        };
        settings.apply(&mut config, 1080, 1081).unwrap();
        assert!(config.local.is_empty());
        assert!(matches!(
            config.dns,
            DnsConfig::LocalDns(NameServerAddr::SocketAddr(address)) if address == settings.direct
        ));
    }

    #[test]
    fn disabled_relay_still_configures_direct_resolution() {
        let mut config = Config::new(ConfigType::Local);
        let settings = Settings::default();
        settings.apply(&mut config, 1080, 1081).unwrap();
        assert!(config.local.is_empty());
        assert!(matches!(
            config.dns,
            DnsConfig::LocalDns(NameServerAddr::SocketAddr(address)) if address == settings.direct
        ));
    }
}
