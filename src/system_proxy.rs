//! Manage the current user's WinINet LAN proxy as a recoverable lease.

use std::io::ErrorKind;
use std::mem::size_of;
use std::ptr::{null, null_mut};

use serde::{Deserialize, Serialize};
use windows_sys::Win32::{
    Foundation::{CloseHandle, GlobalFree, HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0},
    Networking::WinInet::{
        INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH,
        INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_AUTOCONFIG_URL,
        INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_FLAGS_UI, INTERNET_PER_CONN_OPTION_LISTW,
        INTERNET_PER_CONN_OPTIONW, INTERNET_PER_CONN_PROXY_BYPASS, INTERNET_PER_CONN_PROXY_SERVER,
        InternetQueryOptionW, InternetSetOptionW, PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY,
    },
    System::{
        Registry::RegFlushKey,
        Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject},
    },
};
use winreg::{RegKey, enums::HKEY_CURRENT_USER};

const STATE_KEY: &str = r"Software\SR Windows\SystemProxy";
const JOURNAL: &str = "Recovery";

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
struct Settings {
    flags: u32,
    server: Vec<u16>,
    bypass: Vec<u16>,
    pac: Vec<u16>,
}

#[derive(Deserialize, Serialize)]
struct Recovery {
    previous: Settings,
    applied: Settings,
}

struct Lock(HANDLE);

impl Lock {
    fn acquire() -> Result<Self, String> {
        let name: Vec<u16> = "Global\\SR-Windows-SystemProxy"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        // The named mutex covers every executable copy and Windows session.
        // It is acquired and released on the same thread.
        let handle = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return Err("Unable to open the system proxy lock.".into());
        }
        let wait = unsafe { WaitForSingleObject(handle, 0) };
        if wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED {
            unsafe { CloseHandle(handle) };
            return Err("Another instance owns the system proxy lock.".into());
        }
        Ok(Self(handle))
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        // SAFETY: This thread owns the mutex and its handle is valid until closed.
        unsafe {
            ReleaseMutex(self.0);
            CloseHandle(self.0);
        }
    }
}

fn option_list(options: &mut [INTERNET_PER_CONN_OPTIONW]) -> INTERNET_PER_CONN_OPTION_LISTW {
    INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        pszConnection: null_mut(),
        dwOptionCount: options.len() as u32,
        dwOptionError: 0,
        pOptions: options.as_mut_ptr(),
    }
}

fn query() -> Result<Settings, String> {
    let mut options = [
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_FLAGS_UI,
            ..Default::default()
        },
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_PROXY_SERVER,
            ..Default::default()
        },
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_PROXY_BYPASS,
            ..Default::default()
        },
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_AUTOCONFIG_URL,
            ..Default::default()
        },
    ];
    let mut list = option_list(&mut options);
    let mut size = list.dwSize;
    // SAFETY: The option list and backing array remain valid during the call.
    let ok = unsafe {
        InternetQueryOptionW(
            null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&mut list as *mut INTERNET_PER_CONN_OPTION_LISTW).cast(),
            &mut size,
        )
    };
    let mut strings = Vec::new();
    for option in &options[1..] {
        // SAFETY: These options return null or GlobalAlloc-owned UTF-16 strings.
        // WinINet supplies the terminating NUL; free each allocation exactly once.
        let value = unsafe {
            let pointer = option.Value.pszValue;
            if pointer.is_null() {
                Vec::new()
            } else {
                let mut length = 0;
                while *pointer.add(length) != 0 {
                    length += 1;
                }
                let value = std::slice::from_raw_parts(pointer, length).to_vec();
                GlobalFree(pointer.cast());
                value
            }
        };
        strings.push(value);
    }
    if ok == 0 {
        return Err("Unable to read Windows LAN proxy settings.".into());
    }
    let mut strings = strings.into_iter();
    Ok(Settings {
        // SAFETY: The first option is a numeric flags query.
        flags: unsafe { options[0].Value.dwValue },
        server: strings.next().unwrap_or_default(),
        bypass: strings.next().unwrap_or_default(),
        pac: strings.next().unwrap_or_default(),
    })
}

fn set(settings: &Settings) -> Result<(), String> {
    let mut server = settings.server.clone();
    server.push(0);
    let mut options = [
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_FLAGS,
            Value: windows_sys::Win32::Networking::WinInet::INTERNET_PER_CONN_OPTIONW_0 {
                dwValue: settings.flags,
            },
        },
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_PROXY_SERVER,
            Value: windows_sys::Win32::Networking::WinInet::INTERNET_PER_CONN_OPTIONW_0 {
                pszValue: server.as_mut_ptr(),
            },
        },
    ];
    let list = option_list(&mut options);
    // SAFETY: All pointers refer to live stack or vector storage. WinINet copies
    // the supplied settings during the synchronous call. Null selects LAN.
    let ok = unsafe {
        InternetSetOptionW(
            null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&list as *const INTERNET_PER_CONN_OPTION_LISTW).cast(),
            list.dwSize,
        )
    };
    if ok == 0 {
        return Err("Unable to write Windows LAN proxy settings.".into());
    }
    // SAFETY: These notification options require no input buffer.
    unsafe {
        InternetSetOptionW(null(), INTERNET_OPTION_SETTINGS_CHANGED, null(), 0);
        InternetSetOptionW(null(), INTERNET_OPTION_REFRESH, null(), 0);
    }
    Ok(())
}

fn key() -> Result<RegKey, String> {
    RegKey::predef(HKEY_CURRENT_USER)
        .create_subkey(STATE_KEY)
        .map(|(key, _)| key)
        .map_err(|_| "Unable to open the proxy recovery record.".into())
}

fn flush(key: &RegKey) -> Result<(), String> {
    // SAFETY: The registry key remains open for the duration of the call.
    if unsafe { RegFlushKey(key.raw_handle() as _) } != 0 {
        return Err("Unable to flush the proxy recovery record.".into());
    }
    Ok(())
}

fn clear(key: &RegKey) -> Result<(), String> {
    key.delete_value(JOURNAL)
        .map_err(|_| "Unable to clear the proxy recovery record.")?;
    flush(key)
}

#[derive(PartialEq, Eq)]
enum RecoveryAction {
    Restore,
    AlreadyRestored,
    PreserveExternal,
}

fn recovery_action(current: &Settings, recovery: &Recovery) -> RecoveryAction {
    if current == &recovery.previous {
        RecoveryAction::AlreadyRestored
    } else if current == &recovery.applied {
        RecoveryAction::Restore
    } else {
        RecoveryAction::PreserveExternal
    }
}

fn recover_locked() -> Result<(), String> {
    let key = key()?;
    let text: String = match key.get_value(JOURNAL) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("Unable to read the proxy recovery record.".into()),
    };
    let recovery: Recovery = toml::from_str(&text).map_err(|_| "Invalid proxy recovery record.")?;
    match recovery_action(&query()?, &recovery) {
        RecoveryAction::Restore => {
            set(&recovery.previous)?;
            if query()? != recovery.previous {
                return Err("Windows did not restore the original proxy settings.".into());
            }
        }
        RecoveryAction::AlreadyRestored => {}
        RecoveryAction::PreserveExternal => {
            clear(&key)?;
            return Err(
                "Windows proxy settings changed externally. They were not overwritten.".into(),
            );
        }
    }
    clear(&key)
}

/// Recover a previous unclean shutdown without competing with an active owner.
pub fn recover() -> Result<(), String> {
    let _lock = Lock::acquire()?;
    recover_locked()
}

pub struct Lease {
    _lock: Lock,
    released: bool,
}

impl Lease {
    pub fn acquire(port: u16) -> Result<Self, String> {
        let lock = Lock::acquire()?;
        recover_locked()?;
        let previous = query()?;
        let applied = Settings {
            flags: PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
            server: format!("127.0.0.1:{port}").encode_utf16().collect(),
            // Keep the original bypass list and PAC URL; only the flags and
            // proxy endpoint are changed. PAC and auto-detection are inactive.
            ..previous.clone()
        };
        let recovery = Recovery { previous, applied };
        let key = key()?;
        let text = toml::to_string(&recovery).map_err(|_| "Unable to encode proxy recovery.")?;
        key.set_value(JOURNAL, &text)
            .map_err(|_| "Unable to record the original proxy settings.")?;
        // A durable record must exist before changing Windows settings.
        flush(&key)?;
        let result = set(&recovery.applied).and_then(|()| {
            if query()? == recovery.applied {
                Ok(())
            } else {
                Err("Windows did not accept the requested proxy settings.".into())
            }
        });
        if let Err(error) = result {
            let restore = recover_locked();
            return Err(match restore {
                Ok(()) => error,
                Err(restore) => format!("{error} Recovery: {restore}"),
            });
        }
        Ok(Self {
            _lock: lock,
            released: false,
        })
    }

    pub fn release(mut self) -> Result<(), String> {
        self.released = true;
        recover_locked()
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        // Best effort on unwinding; a failed recovery leaves its durable record.
        if !self.released {
            let _ = recover_locked();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_only_settings_owned_by_this_application() {
        let previous = Settings {
            flags: PROXY_TYPE_DIRECT,
            server: Vec::new(),
            bypass: Vec::new(),
            pac: Vec::new(),
        };
        let applied = Settings {
            flags: PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
            server: "127.0.0.1:1081".encode_utf16().collect(),
            ..previous.clone()
        };
        let recovery = Recovery { previous, applied };
        assert!(recovery_action(&recovery.applied, &recovery) == RecoveryAction::Restore);
        assert!(recovery_action(&recovery.previous, &recovery) == RecoveryAction::AlreadyRestored);
        let external = Settings {
            server: "127.0.0.1:8888".encode_utf16().collect(),
            ..recovery.applied.clone()
        };
        assert!(recovery_action(&external, &recovery) == RecoveryAction::PreserveExternal);
    }
}
