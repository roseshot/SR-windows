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
#[cfg_attr(windows, derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(windows, serde(transparent))]
pub struct Secret(pub String);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// Local proxy credentials, independent of the selected Shadowsocks server.
#[derive(Clone, Default)]
#[cfg_attr(windows, derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(windows, serde(deny_unknown_fields))]
pub struct LocalAuth {
    pub username: String,
    pub password: Secret,
}

impl LocalAuth {
    pub fn validate(&self) -> Result<(), String> {
        if self.username.is_empty() && self.password.0.is_empty() {
            return Ok(());
        }
        // RFC 1929 uses a one-byte length for both fields. HTTP Basic uses
        // the first colon as the username/password separator.
        if self.username.is_empty()
            || self.password.0.is_empty()
            || self.username.len() > 255
            || self.password.0.len() > 255
            || self.username.contains(':')
            || self.username.chars().any(char::is_control)
            || self.password.0.chars().any(char::is_control)
        {
            return Err(
                "Enter both local credentials (1–255 UTF-8 bytes; no control characters or colon in username)."
                    .into(),
            );
        }
        Ok(())
    }

    pub fn apply(&self, config: &mut Config) -> Result<(), String> {
        self.validate()?;
        if !self.username.is_empty() {
            for local in &mut config.local {
                // Upstream SOCKS listeners also accept HTTP. Protect both
                // protocol handlers on every local proxy listener.
                let socks = &mut local.config.socks5_auth.passwd;
                socks.add_user(self.username.clone(), self.password.0.clone());
                let http = &mut local.config.http_auth.basic;
                http.add_user(self.username.clone(), self.password.0.clone());
            }
        }
        Ok(())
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

        // The upstream SOCKS listener already dispatches HTTP on the same
        // TCP socket when local-http is enabled.
        if http_port != socks_port {
            let mut http = LocalConfig::new_with_addr(
                SocketAddr::from((Ipv4Addr::LOCALHOST, http_port)).into(),
                ProtocolType::Http,
            );
            http.mode = Mode::TcpOnly;
            config
                .local
                .push(LocalInstanceConfig::with_local_config(http));
        }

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
    }

    #[test]
    fn mixed_listener_and_authentication_config() {
        let mut profile = profile();
        let auth = LocalAuth {
            username: "local-user".into(),
            password: Secret("local:password".into()),
        };
        for mixed in [false, true] {
            if mixed {
                profile.http_port = profile.socks_port.clone();
            }
            let mut config = profile.build().unwrap();
            assert_eq!(config.local.len(), if mixed { 1 } else { 2 });
            assert!(config.local[0].config.mode.enable_udp());
            auth.apply(&mut config).unwrap();
            for local in &config.local {
                assert!(local.config.socks5_auth.auth_required());
                assert!(local.config.http_auth.auth_required());
                let socks = &local.config.socks5_auth.passwd;
                let http = &local.config.http_auth.basic;
                assert!(socks.check_user("local-user", "local:password"));
                assert!(http.check_user("local-user", "local:password"));
            }
        }
    }

    #[test]
    fn local_credentials_validate_protocol_fields() {
        assert!(LocalAuth::default().validate().is_ok());
        for (username, password) in [
            ("user", ""),
            ("", "password"),
            ("user:name", "password"),
            ("user", "\npassword"),
        ] {
            let auth = LocalAuth {
                username: username.into(),
                password: Secret(password.into()),
            };
            assert!(auth.validate().is_err());
        }
        let auth = LocalAuth {
            username: "u".repeat(256),
            password: Secret("p".into()),
        };
        assert!(auth.validate().is_err());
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
