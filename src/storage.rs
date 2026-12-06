//! Persist the application configuration beside the executable.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::Builder;
use zeroize::{Zeroize, Zeroizing};

use crate::config::{LocalAuth, METHODS, Profile, Secret};
use crate::proxy::{Proxy, ProxyList};

const CONFIG_FILE: &str = "config.toml";
const MAX_CONFIG_SIZE: u64 = 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    selected: Option<u64>,
    socks_port: u16,
    http_port: u16,
    #[serde(default)]
    local_auth: LocalAuth,
    local_proxy: bool,
    system_proxy: bool,
    start_minimized: bool,
    start_proxy_on_login: bool,
}

#[derive(Serialize)]
struct ProxyRef<'a> {
    id: u64,
    name: &'a str,
    address: &'a str,
    password: &'a str,
    method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    subscription: Option<&'a str>,
}

#[derive(Serialize)]
struct ListRef<'a> {
    proxy: Selection,
    routing: &'a crate::routing::Policy,
    dns: &'a crate::dns::Settings,
    tun: &'a crate::tun_ingress::Settings,
    proxies: Vec<ProxyRef<'a>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredList {
    proxy: Selection,
    routing: crate::routing::Policy,
    dns: crate::dns::Settings,
    tun: crate::tun_ingress::Settings,
    proxies: Vec<StoredProxy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredProxy {
    id: u64,
    name: String,
    address: String,
    password: String,
    method: String,
    subscription: Option<String>,
}

impl Drop for StoredProxy {
    fn drop(&mut self) {
        self.password.zeroize();
        if let Some(source) = &mut self.subscription {
            source.zeroize();
        }
    }
}

fn decode(contents: &str) -> Result<ProxyList, String> {
    // Parser diagnostics may include credentials from the configuration.
    let stored: StoredList = toml::from_str(contents).map_err(|_| "Invalid TOML configuration.")?;
    let mut list = ProxyList {
        selected: stored.proxy.selected,
        socks_port: stored.proxy.socks_port.to_string(),
        http_port: stored.proxy.http_port.to_string(),
        local_auth: stored.proxy.local_auth,
        routing: stored.routing,
        dns: stored.dns,
        tun: stored.tun,
        local_proxy: stored.proxy.local_proxy,
        system_proxy: stored.proxy.system_proxy,
        start_minimized: stored.proxy.start_minimized,
        start_proxy_on_login: stored.proxy.start_proxy_on_login,
        ..ProxyList::default()
    };
    for mut proxy in stored.proxies {
        let method = METHODS
            .iter()
            .copied()
            .find(|candidate| *candidate == proxy.method)
            .ok_or("Unsupported saved encryption method.")?;
        list.proxies.push(Proxy {
            id: proxy.id,
            name: std::mem::take(&mut proxy.name),
            subscription: proxy.subscription.take().map(Secret),
            profile: Profile {
                address: std::mem::take(&mut proxy.address),
                password: Secret(std::mem::take(&mut proxy.password)),
                method,
                socks_port: list.socks_port.clone(),
                http_port: list.http_port.clone(),
            },
        });
    }
    list.validate()?;
    Ok(list)
}

fn config_path() -> Result<PathBuf, String> {
    let executable =
        std::env::current_exe().map_err(|_| "Unable to locate the executable directory.")?;
    path_for_executable(&executable)
        .ok_or_else(|| "Unable to locate the executable directory.".into())
}

fn path_for_executable(executable: &Path) -> Option<PathBuf> {
    executable
        .parent()
        .map(|directory| directory.join(CONFIG_FILE))
}

pub fn save(list: &ProxyList) -> Result<(), String> {
    save_to(&config_path()?, list)
}

fn save_to(path: &Path, list: &ProxyList) -> Result<(), String> {
    list.validate()?;
    let contents = Zeroizing::new(
        toml::to_string_pretty(&ListRef {
            proxy: Selection {
                selected: list.selected,
                socks_port: crate::config::parse_port(&list.socks_port, "SOCKS5")?,
                http_port: crate::config::parse_port(&list.http_port, "HTTP")?,
                local_auth: list.local_auth.clone(),
                local_proxy: list.local_proxy,
                system_proxy: list.system_proxy,
                start_minimized: list.start_minimized,
                start_proxy_on_login: list.start_proxy_on_login,
            },
            routing: &list.routing,
            dns: &list.dns,
            tun: &list.tun,
            proxies: list
                .proxies
                .iter()
                .map(|proxy| ProxyRef {
                    id: proxy.id,
                    name: &proxy.name,
                    address: &proxy.profile.address,
                    password: &proxy.profile.password.0,
                    method: proxy.profile.method,
                    subscription: proxy.subscription.as_ref().map(|url| url.0.as_str()),
                })
                .collect(),
        })
        .map_err(|_| "Unable to encode the TOML configuration.")?,
    );
    if contents.len() as u64 > MAX_CONFIG_SIZE {
        return Err("The configuration exceeds the size limit.".into());
    }
    write_config(path, contents.as_bytes())
        .map_err(|error| format!("Unable to save config.toml beside the executable: {error}"))
}

fn write_config(path: &Path, contents: &[u8]) -> io::Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Missing config directory"))?;

    // Complete and flush the replacement before touching the existing configuration.
    // A recognizable temporary filename also keeps interrupted saves out of version control.
    let mut temporary = Builder::new()
        .prefix("config.toml.tmp-")
        .tempfile_in(directory)?;
    temporary.write_all(contents)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path).map_err(|error| error.error)?;
    Ok(())
}

pub fn load() -> Result<Option<ProxyList>, String> {
    load_from(&config_path()?)
}

fn load_from(path: &Path) -> Result<Option<ProxyList>, String> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("Unable to open config.toml: {error}")),
    };
    let mut contents = Zeroizing::new(Vec::new());
    file.take(MAX_CONFIG_SIZE + 1)
        .read_to_end(&mut contents)
        .map_err(|error| format!("Unable to read config.toml: {error}"))?;
    if contents.len() as u64 > MAX_CONFIG_SIZE {
        return Err("The configuration exceeds the size limit.".into());
    }
    let document = std::str::from_utf8(&contents).map_err(|_| "Configuration must be UTF-8.")?;
    decode(document).map(Some)
}

pub fn delete() -> Result<(), String> {
    delete_from(&config_path()?)
}

fn delete_from(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Unable to delete config.toml: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = r#"
[proxy]
selected = 1
socks_port = 1080
http_port = 1081
local_proxy = true
system_proxy = true
start_minimized = true
start_proxy_on_login = true

[tun]
enabled = false

[dns]
enabled = true
port = 1053
direct = "223.5.5.5:53"
remote = "1.1.1.1:53"
direct_ecs = "192.0.2.0/24"
proxy_ecs = "2001:db8::/56"

[routing]
enabled = true
default = "proxy"
direct = ["geosite:cn"]
proxy = []

[routing.adaptive]
enabled = false
allow_direct_unknown = false

[[proxies]]
id = 1
name = "Example"
address = "127.0.0.1:8388"
password = "test-only"
method = "aes-256-gcm"
"#;

    #[test]
    fn round_trip_preserves_routing_and_proxies() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(CONFIG_FILE);
        let mut list = decode(EXAMPLE).unwrap();
        list.http_port = list.socks_port.clone();
        list.local_auth = LocalAuth {
            username: "local-user".into(),
            password: Secret("local-test-only".into()),
        };
        let profile = list.active().unwrap().profile.clone();
        list.add("Second", &profile).unwrap();
        save_to(&path, &list).unwrap();
        let loaded = load_from(&path).unwrap().unwrap();
        assert_eq!(loaded.selected, list.selected);
        assert_eq!(loaded.http_port, loaded.socks_port);
        assert_eq!(loaded.local_auth.username, "local-user");
        assert_eq!(loaded.local_auth.password.0, "local-test-only");
        assert_eq!(loaded.proxies.len(), 2);
        assert_eq!(loaded.active().unwrap().profile.password.0, "test-only");
        assert!(loaded.routing.enabled);
        assert!(!loaded.routing.direct_geoip);
        assert!(loaded.local_proxy);
        assert!(!loaded.tun.enabled);
        assert!(loaded.system_proxy);
        assert!(loaded.start_minimized);
        assert!(loaded.start_proxy_on_login);
        assert!(loaded.dns.enabled);
        assert_eq!(loaded.dns.port, 1053);
        assert_eq!(loaded.dns.direct_ecs, "192.0.2.0/24");
        assert_eq!(loaded.dns.proxy_ecs, "2001:db8::/56");
        assert_eq!(loaded.routing.direct, list.routing.direct);
        list.remove_selected();
        save_to(&path, &list).unwrap();
        assert_eq!(load_from(&path).unwrap().unwrap().proxies.len(), 1);
        delete_from(&path).unwrap();
        assert!(load_from(&path).unwrap().is_none());
    }

    #[test]
    fn empty_list_round_trips() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(CONFIG_FILE);
        save_to(&path, &ProxyList::default()).unwrap();
        let loaded = load_from(&path).unwrap().unwrap();
        assert!(loaded.proxies.is_empty());
        assert!(loaded.selected.is_none());
        assert!(!loaded.routing.enabled);
        assert!(loaded.tun.enabled);
        assert!(loaded.tun.automatic);
        assert!(!loaded.local_proxy);
    }

    #[test]
    fn rejects_invalid_selection_and_duplicate_ids() {
        let mut list = decode(EXAMPLE).unwrap();
        list.proxies.push(list.proxies[0].clone());
        assert!(list.validate().is_err());
        list.proxies.pop();
        list.selected = Some(99);
        assert!(list.validate().is_err());
    }

    #[test]
    fn rejects_unknown_fields_and_invalid_toml() {
        assert!(decode("version = 1").is_err());
        assert!(decode("password = [test-only-secret").is_err());
    }

    #[test]
    fn obsolete_fields_and_incomplete_configuration_are_rejected() {
        for obsolete in ["direct_dns", "proxy_dns"] {
            let document = EXAMPLE.replace(
                "allow_direct_unknown = false",
                &format!("allow_direct_unknown = false\n{obsolete} = \"1.1.1.1:53\""),
            );
            assert!(decode(&document).is_err());
        }
        assert!(decode(&EXAMPLE.replace("geosite:cn", "geoip:cn")).is_err());
        assert!(decode(&EXAMPLE.replace("system_proxy = true\n", "")).is_err());
    }

    #[test]
    fn invalid_save_preserves_the_previous_document() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(CONFIG_FILE);
        let mut list = decode(EXAMPLE).unwrap();
        save_to(&path, &list).unwrap();
        let before = fs::read(&path).unwrap();

        list.dns.port = 1080;
        assert!(save_to(&path, &list).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(load_from(&path).unwrap().unwrap().dns.port, 1053);
    }

    #[test]
    fn oversized_config_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(CONFIG_FILE);
        fs::write(&path, vec![0; MAX_CONFIG_SIZE as usize + 1]).unwrap();
        assert!(load_from(&path).is_err());
    }
}
