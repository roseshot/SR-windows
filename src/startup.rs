//! Register the current executable for interactive user logon.

use std::io::ErrorKind;

use winreg::{RegKey, enums::HKEY_CURRENT_USER};

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const VALUE: &str = "SR Windows";

fn command() -> Result<String, String> {
    let path = std::env::current_exe().map_err(|_| "Unable to locate executable.")?;
    let path = path
        .to_str()
        .ok_or("Executable path is not valid Unicode.")?;
    let command = format!("\"{path}\" --startup");
    // Windows documents a 260-character limit for Run command lines.
    if command.encode_utf16().count() >= 260 {
        return Err("Executable path is too long for Windows startup.".into());
    }
    Ok(command)
}

pub fn enabled() -> Result<bool, String> {
    let key = match RegKey::predef(HKEY_CURRENT_USER).open_subkey(RUN_KEY) {
        Ok(key) => key,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err("Unable to read Windows startup registration.".into()),
    };
    match key.get_value::<String, _>(VALUE) {
        Ok(value) => Ok(value == command()?),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(_) => Err("Unable to read Windows startup registration.".into()),
    }
}

pub fn set_enabled(enabled: bool) -> Result<(), String> {
    let (key, _) = RegKey::predef(HKEY_CURRENT_USER)
        .create_subkey(RUN_KEY)
        .map_err(|_| "Unable to open Windows startup registration.")?;
    let command = command()?;
    let existing = match key.get_value::<String, _>(VALUE) {
        Ok(value) => Some(value),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(_) => return Err("Unable to inspect existing startup registration.".into()),
    };
    // Do not overwrite or remove a registration owned by a different executable copy.
    if existing.as_ref().is_some_and(|value| value != &command) {
        return Err("A different SR Windows startup entry already exists.".into());
    }
    if enabled {
        key.set_value(VALUE, &command)
            .map_err(|_| "Unable to enable Windows startup.".into())
    } else if existing.is_some() {
        key.delete_value(VALUE)
            .map_err(|_| "Unable to disable Windows startup.".into())
    } else {
        Ok(())
    }
}
