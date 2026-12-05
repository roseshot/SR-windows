//! Persist the versioned proxy list beside the executable.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::Builder;
use zeroize::{Zeroize, Zeroizing};

use crate::config::{METHODS, Profile, Secret};
use crate::proxy::{Proxy, ProxyList};

const CONFIG_FILE: &str = "config.yaml";
const MAX_CONFIG_SIZE: u64 = 1024 * 1024;
const VERSION: u32 = 2;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyProfile {
    version: u32,
    address: String,
    password: String,
    method: String,
    socks_port: u16,
    http_port: u16,
}

impl Drop for LegacyProfile {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl LegacyProfile {
    fn into_profile(mut self) -> Result<Profile, String> {
        if self.version != 1 {
            return Err("Unsupported saved profile version.".into());
        }
        let method = METHODS
            .iter()
            .copied()
            .find(|candidate| *candidate == self.method)
            .ok_or("Unsupported saved encryption method.")?;
        let profile = Profile {
            address: std::mem::take(&mut self.address),
            password: Secret(std::mem::take(&mut self.password)),
            method,
            socks_port: self.socks_port.to_string(),
            http_port: self.http_port.to_string(),
        };
        profile.build()?;
        Ok(profile)
    }
}

#[derive(Deserialize)]
struct Version {
    version: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    selected: Option<u64>,
    socks_port: u16,
    http_port: u16,
}

#[derive(Serialize)]
struct ProxyRef<'a> {
    id: u64,
    name: &'a str,
    address: &'a str,
    password: &'a str,
    method: &'a str,
}

#[derive(Serialize)]
struct ListRef<'a> {
    version: u32,
    proxy: Selection,
    proxies: Vec<ProxyRef<'a>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredList {
    version: u32,
    proxy: Selection,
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
}

impl Drop for StoredProxy {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

fn decode(yaml: &str) -> Result<ProxyList, String> {
    // Do not expose parser diagnostics, which may include credentials.
    let version: Version =
        serde_saphyr::from_str(yaml).map_err(|_| "Invalid YAML configuration.")?;
    let list = match version.version {
        1 => {
            let old: LegacyProfile =
                serde_saphyr::from_str(yaml).map_err(|_| "Invalid YAML configuration.")?;
            let profile = old.into_profile()?;
            let mut list = ProxyList {
                socks_port: profile.socks_port.clone(),
                http_port: profile.http_port.clone(),
                ..ProxyList::default()
            };
            list.add("Imported proxy", &profile)?;
            list
        }
        VERSION => {
            let stored: StoredList =
                serde_saphyr::from_str(yaml).map_err(|_| "Invalid YAML configuration.")?;
            if stored.version != VERSION {
                return Err("Unsupported configuration version.".into());
            }
            let mut list = ProxyList {
                selected: stored.proxy.selected,
                socks_port: stored.proxy.socks_port.to_string(),
                http_port: stored.proxy.http_port.to_string(),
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
                    profile: Profile {
                        address: std::mem::take(&mut proxy.address),
                        password: Secret(std::mem::take(&mut proxy.password)),
                        method,
                        socks_port: list.socks_port.clone(),
                        http_port: list.http_port.clone(),
                    },
                });
            }
            list
        }
        _ => return Err("Unsupported configuration version.".into()),
    };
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
    let yaml = Zeroizing::new(
        serde_saphyr::to_string(&ListRef {
            version: VERSION,
            proxy: Selection {
                selected: list.selected,
                socks_port: crate::config::parse_port(&list.socks_port, "SOCKS5")?,
                http_port: crate::config::parse_port(&list.http_port, "HTTP")?,
            },
            proxies: list
                .proxies
                .iter()
                .map(|proxy| ProxyRef {
                    id: proxy.id,
                    name: &proxy.name,
                    address: &proxy.profile.address,
                    password: &proxy.profile.password.0,
                    method: proxy.profile.method,
                })
                .collect(),
        })
        .map_err(|_| "Unable to encode the YAML configuration.")?,
    );
    if yaml.len() as u64 > MAX_CONFIG_SIZE {
        return Err("The configuration exceeds the size limit.".into());
    }
    write_config(path, yaml.as_bytes())
        .map_err(|error| format!("Unable to save config.yaml beside the executable: {error}"))
}

fn write_config(path: &Path, contents: &[u8]) -> io::Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Missing config directory"))?;

    // Complete and flush the replacement before touching the existing configuration.
    // A recognizable temporary filename also keeps interrupted saves out of version control.
    let mut temporary = Builder::new()
        .prefix("config.yaml.tmp-")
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
        Err(error) => return Err(format!("Unable to open config.yaml: {error}")),
    };
    let mut contents = Zeroizing::new(Vec::new());
    file.take(MAX_CONFIG_SIZE + 1)
        .read_to_end(&mut contents)
        .map_err(|error| format!("Unable to read config.yaml: {error}"))?;
    if contents.len() as u64 > MAX_CONFIG_SIZE {
        return Err("The configuration exceeds the size limit.".into());
    }
    let yaml = std::str::from_utf8(&contents).map_err(|_| "Configuration must be UTF-8.")?;
    decode(yaml).map(Some)
}

pub fn delete() -> Result<(), String> {
    delete_from(&config_path()?)
}

fn delete_from(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Unable to delete config.yaml: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEGACY: &str = "version: 1\naddress: '127.0.0.1:8388'\npassword: test-only\nmethod: aes-256-gcm\nsocks_port: 1080\nhttp_port: 1081\n";

    #[test]
    fn migrates_and_round_trips_multiple_proxies() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(CONFIG_FILE);
        let mut list = decode(LEGACY).unwrap();
        let profile = list.active().unwrap().profile.clone();
        assert_eq!(profile.password.0, "test-only");
        list.add("Second", &profile).unwrap();
        save_to(&path, &list).unwrap();
        let loaded = load_from(&path).unwrap().unwrap();
        assert_eq!(loaded.selected, list.selected);
        assert_eq!(loaded.proxies.len(), 2);
        list.remove_selected();
        save_to(&path, &list).unwrap();
        assert_eq!(load_from(&path).unwrap().unwrap().proxies.len(), 1);
        delete_from(&path).unwrap();
        assert!(load_from(&path).unwrap().is_none());
    }

    #[test]
    fn rejects_invalid_selection_and_duplicate_ids() {
        let mut list = decode(LEGACY).unwrap();
        list.proxies.push(list.proxies[0].clone());
        assert!(list.validate().is_err());
        list.proxies.pop();
        list.selected = Some(99);
        assert!(list.validate().is_err());
    }

    #[test]
    fn rejects_invalid_yaml_and_version() {
        assert!(decode("version: 99").is_err());
        assert!(decode("password: [test-only-secret").is_err());
    }

    #[test]
    fn oversized_config_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(CONFIG_FILE);
        fs::write(&path, vec![0; MAX_CONFIG_SIZE as usize + 1]).unwrap();
        assert!(load_from(&path).is_err());
    }
}
