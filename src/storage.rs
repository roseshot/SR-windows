//! Store an explicitly saved YAML profile beside the executable.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::Builder;
use zeroize::{Zeroize, Zeroizing};

use crate::config::{METHODS, Profile, Secret};

const CONFIG_FILE: &str = "config.yaml";
const MAX_CONFIG_SIZE: u64 = 1024 * 1024;
const VERSION: u32 = 1;

#[derive(Serialize)]
struct ProfileRef<'a> {
    version: u32,
    address: &'a str,
    password: &'a str,
    method: &'a str,
    socks_port: u16,
    http_port: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredProfile {
    version: u32,
    address: String,
    password: String,
    method: String,
    socks_port: u16,
    http_port: u16,
}

impl Drop for StoredProfile {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl StoredProfile {
    fn into_profile(mut self) -> Result<Profile, String> {
        if self.version != VERSION {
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

pub fn save(profile: &Profile) -> Result<(), String> {
    save_to(&config_path()?, profile)
}

fn save_to(path: &Path, profile: &Profile) -> Result<(), String> {
    profile.build()?;
    let yaml = Zeroizing::new(
        serde_saphyr::to_string(&ProfileRef {
            version: VERSION,
            address: &profile.address,
            password: &profile.password.0,
            method: profile.method,
            socks_port: profile
                .socks_port
                .trim()
                .parse()
                .map_err(|_| "Invalid SOCKS5 port.")?,
            http_port: profile
                .http_port
                .trim()
                .parse()
                .map_err(|_| "Invalid HTTP port.")?,
        })
        .map_err(|_| "Unable to encode the YAML profile.")?,
    );
    if yaml.len() as u64 > MAX_CONFIG_SIZE {
        return Err("The profile exceeds the configuration size limit.".into());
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

pub fn load() -> Result<Profile, String> {
    load_from(&config_path()?)
}

fn load_from(path: &Path) -> Result<Profile, String> {
    let file = File::open(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            "No config.yaml found beside the executable.".into()
        } else {
            format!("Unable to open config.yaml: {error}")
        }
    })?;
    let mut contents = Zeroizing::new(Vec::new());
    file.take(MAX_CONFIG_SIZE + 1)
        .read_to_end(&mut contents)
        .map_err(|error| format!("Unable to read config.yaml: {error}"))?;
    if contents.len() as u64 > MAX_CONFIG_SIZE {
        return Err("The saved profile exceeds the configuration size limit.".into());
    }
    let yaml = std::str::from_utf8(&contents).map_err(|_| "Configuration must be UTF-8.")?;
    // Parser diagnostics can contain credentials from the source document.
    let stored: StoredProfile =
        serde_saphyr::from_str(yaml).map_err(|_| "Invalid YAML configuration.")?;
    stored.into_profile()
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

    #[test]
    fn config_path_is_relative_to_executable() {
        let executable = Path::new(r"C:\Apps\SR Windows\sr-windows.exe");
        assert_eq!(
            path_for_executable(executable),
            Some(PathBuf::from(r"C:\Apps\SR Windows\config.yaml"))
        );
    }

    #[test]
    fn saved_profile_can_be_replaced_and_deleted() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join(CONFIG_FILE);
        let mut profile = Profile {
            address: "127.0.0.1:8388".into(),
            password: Secret("test-only-password: # unicode \u{2603}".into()),
            ..Profile::default()
        };

        save_to(&path, &profile).expect("save");
        let yaml = fs::read_to_string(&path).expect("read YAML profile");
        assert!(yaml.contains("test-only-password"));
        let loaded = load_from(&path).expect("load");
        assert_eq!(loaded.password.0, profile.password.0);

        profile.address = "127.0.0.1:8389".into();
        save_to(&path, &profile).expect("replace");
        assert_eq!(load_from(&path).unwrap().address, profile.address);

        delete_from(&path).expect("delete");
        delete_from(&path).expect("idempotent delete");
        assert!(!path.exists());
        assert!(load_from(&path).is_err());
    }

    #[test]
    fn oversized_config_is_rejected() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join(CONFIG_FILE);
        fs::write(&path, vec![0; MAX_CONFIG_SIZE as usize + 1]).expect("write");
        assert!(load_from(&path).is_err());
    }

    #[test]
    fn malformed_yaml_is_rejected_without_exposing_password() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join(CONFIG_FILE);
        fs::write(&path, "password: [test-only-secret").expect("write");
        let error = load_from(&path).err().expect("invalid YAML");
        assert_eq!(error, "Invalid YAML configuration.");
        assert!(!error.contains("test-only-secret"));
    }

    #[test]
    fn invalid_profile_does_not_replace_existing_config() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join(CONFIG_FILE);
        let mut profile = Profile {
            address: "127.0.0.1:8388".into(),
            password: Secret("test-only".into()),
            ..Profile::default()
        };
        save_to(&path, &profile).expect("save");
        profile.http_port = profile.socks_port.clone();
        assert!(save_to(&path, &profile).is_err());
        assert_eq!(load_from(&path).unwrap().http_port, "1081");
    }

    #[test]
    fn rejects_unknown_profile_version() {
        let stored = StoredProfile {
            version: VERSION + 1,
            address: String::new(),
            password: String::new(),
            method: String::new(),
            socks_port: 1080,
            http_port: 1081,
        };
        assert!(stored.into_profile().is_err());
    }
}
