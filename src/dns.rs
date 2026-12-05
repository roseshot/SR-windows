//! Configure the upstream loopback DNS relay without changing system DNS.

use std::net::{Ipv4Addr, SocketAddr};

use serde::{Deserialize, Serialize};
use shadowsocks::config::Mode;
use shadowsocks_service::{
    config::{Config, LocalConfig, LocalInstanceConfig, ProtocolType},
    local::dns::NameServerAddr,
};

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub enabled: bool,
    pub port: u16,
    pub direct: String,
    pub remote: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 1053,
            direct: "223.5.5.5:53".into(),
            remote: "1.1.1.1:53".into(),
        }
    }
}

impl Settings {
    fn endpoints(&self, socks: u16, http: u16) -> Result<(SocketAddr, SocketAddr), String> {
        if self.port == 0 || self.port == socks || self.port == http {
            return Err("DNS listener must use a distinct, nonzero port.".into());
        }
        let parse = |value: &str| -> Result<SocketAddr, String> {
            let address: SocketAddr = value
                .parse()
                .map_err(|_| "DNS endpoints must be IP addresses with ports.")?;
            if address.port() == 0 || address.ip().is_unspecified() {
                return Err("Invalid DNS endpoint.".into());
            }
            if address.ip().is_loopback() && address.port() == self.port {
                return Err("DNS endpoint would loop back to the relay.".into());
            }
            Ok(address)
        };
        Ok((parse(&self.direct)?, parse(&self.remote)?))
    }

    pub fn validate(&self, socks: u16, http: u16) -> Result<(), String> {
        if self.enabled {
            self.endpoints(socks, http)?;
        }
        Ok(())
    }

    pub fn apply(&self, config: &mut Config, socks: u16, http: u16) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        let (direct, remote) = self.endpoints(socks, http)?;
        let mut listener = LocalConfig::new_with_addr(
            SocketAddr::from((Ipv4Addr::LOCALHOST, self.port)).into(),
            ProtocolType::Dns,
        );
        listener.mode = Mode::TcpAndUdp;
        listener.local_dns_addr = Some(NameServerAddr::SocketAddr(direct));
        listener.remote_dns_addr = Some(remote.into());
        config
            .local
            .push(LocalInstanceConfig::with_local_config(listener));
        config
            .check_integrity()
            .map_err(|_| "Invalid DNS relay configuration.".into())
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
        settings.direct = "127.0.0.1:1053".into();
        assert!(settings.validate(1080, 1081).is_err());
        settings.direct = "[::1]:53".into();
        assert!(settings.validate(1080, 1081).is_ok());
    }

    #[test]
    fn disabled_relay_leaves_configuration_unchanged() {
        let mut config = Config::new(ConfigType::Local);
        Settings::default().apply(&mut config, 1080, 1081).unwrap();
        assert!(config.local.is_empty());
    }
}
