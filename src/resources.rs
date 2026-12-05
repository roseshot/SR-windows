//! Activate a complete, verified geodata generation through one atomic pointer.

use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use tempfile::{Builder, NamedTempFile, TempDir};

const CURRENT: &str = "current";

pub fn root() -> Result<PathBuf, String> {
    let executable = std::env::current_exe().map_err(|_| "Unable to locate executable.")?;
    Ok(executable
        .parent()
        .ok_or("Unable to locate executable directory.")?
        .join("resources"))
}

pub fn active(root: &Path) -> Result<PathBuf, String> {
    let file = match File::open(root.join(CURRENT)) {
        Ok(file) => file,
        // A manually installed pair needs no activation marker.
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(root.to_owned()),
        Err(_) => return Err("Unable to read active routing resource set.".into()),
    };
    let mut name = String::new();
    file.take(129)
        .read_to_string(&mut name)
        .map_err(|_| "Invalid routing resource set marker.")?;
    if name.len() > 128 {
        return Err("Routing resource set marker exceeds its size limit.".into());
    }
    let name = name.trim();
    if !name.starts_with("set-")
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err("Invalid routing resource set marker.".into());
    }
    let directory = root.join(name);
    if !complete(&directory) {
        return Err("Active routing resource set is incomplete.".into());
    }
    Ok(directory)
}

pub fn stage(root: &Path) -> Result<TempDir, String> {
    fs::create_dir_all(root).map_err(|_| "Unable to create resources directory.")?;
    Builder::new()
        .prefix("set-")
        .tempdir_in(root)
        .map_err(|_| "Unable to stage routing resource set.".into())
}

pub fn write(directory: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    let mut file = File::create(directory.join(name))
        .map_err(|_| "Unable to create routing resource file.")?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| "Unable to write routing resource file.".to_owned())
}

fn complete(directory: &Path) -> bool {
    ["geoip.dat", "geosite.dat"]
        .iter()
        .all(|name| directory.join(name).is_file())
}

pub fn activate(root: &Path, staged: TempDir) -> Result<(), String> {
    if !complete(staged.path()) {
        return Err("Incomplete routing resource set.".into());
    }
    let name = staged
        .path()
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("Invalid staged resource directory.")?;
    let mut marker =
        NamedTempFile::new_in(root).map_err(|_| "Unable to create routing resource marker.")?;
    marker
        .write_all(name.as_bytes())
        .and_then(|()| marker.as_file().sync_all())
        .map_err(|_| "Unable to write routing resource marker.")?;
    // Keep the generation before publishing its name. A failed marker replacement
    // leaves the old generation active, with at most one unused staged directory.
    let _directory = staged.keep();
    marker
        .persist(root.join(CURRENT))
        .map_err(|_| "Unable to activate routing resource set.")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_update_preserves_the_active_generation() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        assert_eq!(active(root).unwrap(), root);
        let complete = stage(root).unwrap();
        write(complete.path(), "geoip.dat", b"ip").unwrap();
        write(complete.path(), "geosite.dat", b"site").unwrap();
        activate(root, complete).unwrap();
        let previous = active(root).unwrap();

        let partial = stage(root).unwrap();
        write(partial.path(), "geoip.dat", b"new ip").unwrap();
        assert!(activate(root, partial).is_err());
        assert_eq!(active(root).unwrap(), previous);
        assert_eq!(fs::read(previous.join("geoip.dat")).unwrap(), b"ip");
    }

    #[test]
    fn successful_update_replaces_the_whole_generation() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let first = stage(root).unwrap();
        write(first.path(), "geoip.dat", b"old ip").unwrap();
        write(first.path(), "geosite.dat", b"old site").unwrap();
        activate(root, first).unwrap();
        let old = active(root).unwrap();

        let second = stage(root).unwrap();
        write(second.path(), "geoip.dat", b"new ip").unwrap();
        write(second.path(), "geosite.dat", b"new site").unwrap();
        activate(root, second).unwrap();
        let current = active(root).unwrap();

        assert_ne!(old, current);
        assert_eq!(fs::read(current.join("geoip.dat")).unwrap(), b"new ip");
        assert_eq!(fs::read(current.join("geosite.dat")).unwrap(), b"new site");
        assert_eq!(fs::read(old.join("geoip.dat")).unwrap(), b"old ip");
        fs::remove_file(current.join("geosite.dat")).unwrap();
        assert!(active(root).is_err());
    }

    #[test]
    fn oversized_marker_is_rejected_before_trimming() {
        let root = tempfile::tempdir().unwrap();
        let staged = stage(root.path()).unwrap();
        write(staged.path(), "geoip.dat", b"ip").unwrap();
        write(staged.path(), "geosite.dat", b"site").unwrap();
        activate(root.path(), staged).unwrap();
        let marker = root.path().join(CURRENT);
        let mut name = fs::read_to_string(&marker).unwrap();
        name.push_str(&" ".repeat(129));
        fs::write(&marker, name).unwrap();
        assert!(active(root.path()).is_err());
    }

    #[test]
    fn marker_cannot_escape_resources_directory() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join(CURRENT), "../outside").unwrap();
        assert!(active(root.path()).is_err());
    }
}
