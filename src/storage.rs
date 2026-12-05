//! Store an explicitly saved, DPAPI-protected profile beside the executable.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use zeroize::{Zeroize, Zeroizing};

use crate::config::{METHODS, Profile, Secret};

const CONFIG_FILE: &str = "config.dat";
const MAX_CONFIG_SIZE: u64 = 1024 * 1024;
const VERSION: u32 = 1;

#[derive(Serialize)]
struct ProfileRef<'a> {
    version: u32,
    address: &'a str,
    password: &'a str,
    method: &'a str,
    socks_port: &'a str,
    http_port: &'a str,
}

#[derive(Deserialize)]
struct StoredProfile {
    version: u32,
    address: String,
    password: String,
    method: String,
    socks_port: String,
    http_port: String,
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
            socks_port: std::mem::take(&mut self.socks_port),
            http_port: std::mem::take(&mut self.http_port),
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
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&ProfileRef {
            version: VERSION,
            address: &profile.address,
            password: &profile.password.0,
            method: profile.method,
            socks_port: &profile.socks_port,
            http_port: &profile.http_port,
        })
        .map_err(|_| "Unable to encode the profile.")?,
    );
    let encrypted =
        protect(&plaintext, false).map_err(|_| "Windows could not encrypt the profile.")?;
    if encrypted.len() as u64 > MAX_CONFIG_SIZE {
        return Err("The encrypted profile exceeds the configuration size limit.".into());
    }
    write_config(path, &encrypted)
        .map_err(|error| format!("Unable to save config.dat beside the executable: {error}"))
}

fn write_config(path: &Path, encrypted: &[u8]) -> io::Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Missing config directory"))?;

    // Encrypt before touching disk and replace the old file only after a complete write.
    // A temporary file in the same directory keeps the replacement on the same volume.
    let mut temporary = NamedTempFile::new_in(directory)?;
    temporary.write_all(encrypted)?;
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
            "No config.dat found beside the executable.".into()
        } else {
            format!("Unable to open config.dat: {error}")
        }
    })?;
    let mut encrypted = Vec::new();
    file.take(MAX_CONFIG_SIZE + 1)
        .read_to_end(&mut encrypted)
        .map_err(|error| format!("Unable to read config.dat: {error}"))?;
    if encrypted.len() as u64 > MAX_CONFIG_SIZE {
        return Err("The saved profile exceeds the configuration size limit.".into());
    }
    let plaintext =
        protect(&encrypted, true).map_err(|_| "Windows could not decrypt the saved profile.")?;
    let stored: StoredProfile =
        serde_json::from_slice(&plaintext).map_err(|_| "Invalid saved profile format.")?;
    stored.into_profile()
}

pub fn delete() -> Result<(), String> {
    delete_from(&config_path()?)
}

fn delete_from(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Unable to delete config.dat: {error}")),
    }
}

fn protect(input: &[u8], decrypt: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    let size = u32::try_from(input.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "DPAPI input too large"))?;
    let input = CRYPT_INTEGER_BLOB {
        cbData: size,
        pbData: input.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };

    // SAFETY: The input and output blobs remain valid for the synchronous call.
    // Optional arguments are null and the UI is explicitly disabled.
    let success = unsafe {
        if decrypt {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if success == 0 {
        return Err(io::Error::last_os_error());
    }
    if output.pbData.is_null() {
        return Ok(Zeroizing::new(Vec::new()));
    }

    // SAFETY: DPAPI owns this allocation until LocalFree. Copy its bytes into
    // Rust-owned storage, clear the original buffer, and release it exactly once.
    let result = unsafe {
        let bytes = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let result = Zeroizing::new(bytes.to_vec());
        bytes.zeroize();
        LocalFree(output.pbData.cast());
        result
    };
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_path_is_relative_to_executable() {
        let executable = Path::new(r"C:\Apps\SR Windows\sr-windows.exe");
        assert_eq!(
            path_for_executable(executable),
            Some(PathBuf::from(r"C:\Apps\SR Windows\config.dat"))
        );
    }

    #[test]
    fn saved_profile_can_be_replaced_and_deleted() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join(CONFIG_FILE);
        let mut profile = Profile {
            address: "127.0.0.1:8388".into(),
            password: Secret("test-only-password".into()),
            ..Profile::default()
        };

        save_to(&path, &profile).expect("save");
        let encrypted = fs::read(&path).expect("read encrypted profile");
        assert!(
            !encrypted
                .windows(b"test-only-password".len())
                .any(|part| part == b"test-only-password")
        );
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
    fn dpapi_round_trip() {
        let plaintext = b"test-only profile";
        let encrypted = protect(plaintext, false).expect("encrypt");
        assert_ne!(encrypted.as_slice(), plaintext);
        let decrypted = protect(&encrypted, true).expect("decrypt");
        assert_eq!(decrypted.as_slice(), plaintext);
    }

    #[test]
    fn invalid_ciphertext_is_rejected() {
        assert!(protect(b"not a DPAPI blob", true).is_err());
    }

    #[test]
    fn rejects_unknown_profile_version() {
        let stored = StoredProfile {
            version: VERSION + 1,
            address: String::new(),
            password: String::new(),
            method: String::new(),
            socks_port: String::new(),
            http_port: String::new(),
        };
        assert!(stored.into_profile().is_err());
    }
}
