//! Validate UI input before constructing the upstream local service configuration.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};

use shadowsocks::config::{Mode, ServerAddr, ServerConfig, ServerSource};
use shadowsocks_service::config::{
    Config, ConfigType, LocalConfig, LocalInstanceConfig, ProtocolType, ServerInstanceConfig,
};

pub const METHODS: &[&str] = &[
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

/// Prevent credentials from appearing in derived debug output, including UI messages.
#[derive(Clone, Default)]
pub struct Secret(pub String);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

#[derive(Clone)]
pub struct Profile {
    pub address: String,
    pub password: Secret,
    pub method: &'static str,
    pub socks_port: String,
    pub http_port: String,
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            address: String::new(),
            password: Secret::default(),
            method: METHODS[1],
            socks_port: "1080".into(),
            http_port: "1081".into(),
        }
    }
}

impl Profile {
    pub fn import_url(&mut self, url: &str) -> Result<Option<String>, String> {
        let server = ServerConfig::from_url(url.trim())
            .map_err(|_| "Invalid or unsupported Shadowsocks URL.".to_owned())?;
        if server.plugin().is_some() {
            return Err("External plugins are not supported.".into());
        }
        let method = server.method().to_string();
        let method = METHODS
            .iter()
            .copied()
            .find(|candidate| *candidate == method)
            .ok_or("Unsupported encryption method.")?;

        self.address = server.addr().to_string();
        self.password = Secret(server.export_password());
        self.method = method;
        Ok(server.remarks().map(str::to_owned))
    }

    pub fn export_url(&self) -> Result<String, String> {
        let address = self
            .address
            .trim()
            .parse::<ServerAddr>()
            .map_err(|_| "Invalid server address.")?;
        let method = self
            .method
            .parse()
            .map_err(|_| "Invalid encryption method.")?;
        let server = ServerConfig::new(address, self.password.0.clone(), method)
            .map_err(|_| "Invalid password or encryption key.")?;
        Ok(server.to_url())
    }

    pub fn build(&self) -> Result<Config, String> {
        let address = self
            .address
            .trim()
            .parse::<ServerAddr>()
            .map_err(|_| "Enter a server address as host:port.".to_owned())?;
        if address.port() == 0 {
            return Err("The server port must be greater than zero.".into());
        }
        if self.password.0.is_empty() {
            return Err("Enter a password or AEAD-2022 key.".into());
        }
        let socks_port = parse_port(&self.socks_port, "SOCKS5")?;
        let http_port = parse_port(&self.http_port, "HTTP")?;
        if socks_port == http_port {
            return Err("SOCKS5 and HTTP ports must be different.".into());
        }
        let method = self
            .method
            .parse()
            .map_err(|_| "Unsupported encryption method.".to_owned())?;
        let mut server = ServerConfig::new(address, self.password.0.clone(), method)
            .map_err(|_| "Invalid password or encryption key.".to_owned())?;
        server.set_mode(Mode::TcpAndUdp);
        server.set_source(ServerSource::Default);

        let mut config = Config::new(ConfigType::Local);
        config
            .server
            .push(ServerInstanceConfig::with_server_config(server));

        // Local listeners are intentionally restricted to loopback; neither exposes a LAN proxy.
        let mut socks = LocalConfig::new_with_addr(
            SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port)).into(),
            ProtocolType::Socks,
        );
        socks.mode = Mode::TcpAndUdp;
        config
            .local
            .push(LocalInstanceConfig::with_local_config(socks));

        let mut http = LocalConfig::new_with_addr(
            SocketAddr::from((Ipv4Addr::LOCALHOST, http_port)).into(),
            ProtocolType::Http,
        );
        http.mode = Mode::TcpOnly;
        config
            .local
            .push(LocalInstanceConfig::with_local_config(http));

        config
            .check_integrity()
            .map_err(|_| "Invalid local proxy configuration.".to_owned())?;
        Ok(config)
    }
}

pub(crate) fn parse_port(value: &str, label: &str) -> Result<u16, String> {
    value
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| format!("{label} port must be between 1 and 65535."))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> Profile {
        Profile {
            address: "127.0.0.1:8388".into(),
            password: Secret("test-only".into()),
            ..Profile::default()
        }
    }

    #[test]
    fn valid_profile_builds_two_local_listeners() {
        let config = profile().build().expect("valid configuration");
        assert_eq!(config.server.len(), 1);
        assert_eq!(config.local.len(), 2);
        assert_eq!(
            config.local[0].config.addr.as_ref().unwrap().to_string(),
            "127.0.0.1:1080"
        );
        assert_eq!(
            config.local[1].config.addr.as_ref().unwrap().to_string(),
            "127.0.0.1:1081"
        );
    }

    #[test]
    fn invalid_ports_are_rejected() {
        for invalid in ["0", "65536", "-1", "abc", ""] {
            assert!(parse_port(invalid, "Test").is_err());
        }
        let mut profile = profile();
        profile.http_port = profile.socks_port.clone();
        assert!(profile.build().is_err());
    }

    #[test]
    fn invalid_credentials_are_rejected() {
        let mut profile = profile();
        profile.password = Secret::default();
        assert!(profile.build().is_err());
        assert!(profile.import_url("not-a-url").is_err());
    }

    #[test]
    fn imports_upstream_share_url() {
        let mut profile = profile();
        let server = ServerConfig::new(
            "127.0.0.1:8388".parse::<ServerAddr>().unwrap(),
            "example-password",
            "aes-256-gcm".parse().unwrap(),
        )
        .unwrap();
        profile.import_url(&server.to_url()).unwrap();
        assert_eq!(profile.address, "127.0.0.1:8388");
        assert_eq!(profile.password.0, "example-password");
        assert_eq!(profile.method, "aes-256-gcm");
    }

    #[test]
    fn debug_output_redacts_secrets() {
        assert_eq!(format!("{:?}", Secret("secret".into())), "[redacted]");
    }
}
