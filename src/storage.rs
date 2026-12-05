//! Store one explicitly saved profile as a user-scoped DPAPI-protected registry value.

use std::io;
use std::ptr::{null, null_mut};

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, KEY_SET_VALUE, REG_BINARY};
use zeroize::{Zeroize, Zeroizing};

use crate::config::{METHODS, Profile, Secret};

const KEY: &str = r"Software\Roseshot\SR Windows";
const VALUE: &str = "EncryptedProfile";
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

pub fn save(profile: &Profile) -> Result<(), String> {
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
    let (key, _) = RegKey::predef(HKEY_CURRENT_USER)
        .create_subkey(KEY)
        .map_err(|_| "Unable to open the profile registry key.")?;

    // Replacing one registry value avoids a partially written multi-field profile.
    key.set_raw_value(
        VALUE,
        &winreg::RegValue {
            vtype: REG_BINARY,
            bytes: encrypted.to_vec(),
        },
    )
    .map_err(|_| "Unable to save the encrypted profile.".into())
}

pub fn load() -> Result<Profile, String> {
    let value = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(KEY)
        .and_then(|key| key.get_raw_value(VALUE))
        .map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                "No saved profile found."
            } else {
                "Unable to read the saved profile."
            }
        })?;
    if value.vtype != REG_BINARY {
        return Err("Invalid saved profile format.".into());
    }
    let plaintext = protect(&value.bytes, true)
        .map_err(|_| "Windows could not decrypt the saved profile.")?;
    let stored: StoredProfile =
        serde_json::from_slice(&plaintext).map_err(|_| "Invalid saved profile format.")?;
    stored.into_profile()
}

pub fn delete() -> Result<(), String> {
    let result = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(KEY, KEY_SET_VALUE)
        .and_then(|key| key.delete_value(VALUE));
    match result {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("Unable to delete the saved profile.".into()),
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
