//! Fetch explicitly requested subscriptions and verified routing resources.

use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use base64::{Engine, engine::general_purpose};
use reqwest::blocking::Client;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

const MAX_DATABASE: u64 = 64 * 1024 * 1024;
const MAX_SUBSCRIPTION: u64 = 1024 * 1024;
const RELEASE_API: &str =
    "https://api.github.com/repos/Loyalsoldier/v2ray-rules-dat/releases/latest";
const RULES: &str = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download";

fn client() -> Result<Client, String> {
    Client::builder()
        .https_only(true)
        .no_proxy()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(120))
        .user_agent("SR-Windows")
        .build()
        .map_err(|_| "Unable to initialize HTTPS client.".into())
}

fn get(client: &Client, url: &str, limit: u64) -> Result<Vec<u8>, String> {
    let response = client
        .get(url)
        .send()
        .and_then(reqwest::blocking::Response::error_for_status)
        .map_err(|_| "HTTPS download failed.")?;
    let mut bytes = Vec::new();
    response
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Unable to read download.")?;
    if bytes.len() as u64 > limit {
        return Err("Download exceeds its size limit.".into());
    }
    Ok(bytes)
}

fn checksum_matches(bytes: &[u8], checksum: &str) -> bool {
    let expected = checksum.split_whitespace().next().unwrap_or("");
    expected.len() == 64 && format!("{:x}", Sha256::digest(bytes)).eq_ignore_ascii_case(expected)
}

fn stage(directory: &Path, bytes: &[u8]) -> Result<NamedTempFile, String> {
    let mut file =
        NamedTempFile::new_in(directory).map_err(|_| "Unable to create resource file.")?;
    file.write_all(bytes)
        .and_then(|()| file.as_file().sync_all())
        .map_err(|_| "Unable to write resource file.")?;
    Ok(file)
}

pub fn update_rules() -> Result<(), String> {
    let executable = std::env::current_exe().map_err(|_| "Unable to locate executable.")?;
    let directory = executable
        .parent()
        .ok_or("Unable to locate executable directory.")?
        .join("resources");
    std::fs::create_dir_all(&directory).map_err(|_| "Unable to create resources directory.")?;
    let client = client()?;
    #[derive(serde::Deserialize)]
    struct Release {
        tag_name: String,
    }
    // Resolve latest once, so all files and checksums refer to one release.
    let release: Release = serde_json::from_slice(&get(&client, RELEASE_API, MAX_SUBSCRIPTION)?)
        .map_err(|_| "Unable to resolve routing database release.")?;
    let tag = release.tag_name;
    if tag.len() != 12 || !tag.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("Unexpected routing database release tag.".into());
    }
    let mut staged = Vec::new();
    // Verify both downloads before replacing either installed database.
    for name in ["geoip.dat", "geosite.dat"] {
        let url = format!("{RULES}/{tag}/{name}");
        let bytes = get(&client, &url, MAX_DATABASE)?;
        let checksum = get(&client, &format!("{url}.sha256sum"), 4096)?;
        let checksum = std::str::from_utf8(&checksum).map_err(|_| "Invalid checksum file.")?;
        if !checksum_matches(&bytes, checksum) {
            return Err("Routing database checksum mismatch.".into());
        }
        crate::routing::validate_data(name, &bytes)?;
        staged.push((name, stage(&directory, &bytes)?));
    }
    for (name, file) in staged {
        file.persist(directory.join(name))
            .map_err(|_| "Unable to replace routing database.")?;
    }
    Ok(())
}

#[derive(serde::Deserialize)]
struct Sip008 {
    version: u32,
    servers: Vec<Sip008Server>,
}

#[derive(serde::Deserialize)]
struct Sip008Server {
    id: String,
    #[serde(default)]
    remarks: String,
    server: String,
    server_port: u16,
    method: String,
    password: String,
    #[serde(default)]
    plugin: String,
    #[serde(default)]
    plugin_opts: String,
}

impl Drop for Sip008Server {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.password.zeroize();
    }
}

fn sip008_urls(text: &str) -> Result<String, String> {
    use shadowsocks::config::{ServerAddr, ServerConfig};

    let document: Sip008 = serde_json::from_str(text).map_err(|_| "Invalid SIP008 subscription.")?;
    if document.version != 1 || document.servers.is_empty() {
        return Err("Unsupported or empty SIP008 subscription.".into());
    }
    let mut ids = std::collections::HashSet::new();
    let mut urls = Vec::new();
    for node in &document.servers {
        if node.id.trim().is_empty() || !ids.insert(&node.id) {
            return Err("SIP008 server IDs must be nonempty and unique.".into());
        }
        if !node.plugin.is_empty() || !node.plugin_opts.is_empty() {
            return Err("External plugins are not supported.".into());
        }
        if node.server_port == 0 || node.password.is_empty() {
            return Err("Invalid SIP008 server port or password.".into());
        }
        if !crate::config::METHODS.contains(&node.method.as_str()) {
            return Err("Unsupported SIP008 encryption method.".into());
        }
        let address = if node.server.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{}]:{}", node.server, node.server_port)
        } else {
            format!("{}:{}", node.server, node.server_port)
        };
        let address: ServerAddr = address
            .parse()
            .map_err(|_| "Invalid SIP008 server address.")?;
        let method = node
            .method
            .parse()
            .map_err(|_| "Invalid SIP008 encryption method.")?;
        let mut server = ServerConfig::new(address, node.password.clone(), method)
            .map_err(|_| "Invalid SIP008 encryption key.")?;
        server.set_remarks(node.remarks.clone());
        urls.push(server.to_url());
    }
    Ok(urls.join("\n"))
}

fn decode_subscription(text: &str) -> Result<String, String> {
    let text = text.trim();
    if text.starts_with('{') {
        return sip008_urls(text);
    }
    if text.starts_with("ss://") {
        return Ok(text.to_owned());
    }
    let encoded: String = text.split_whitespace().collect();
    let decoded = [
        &general_purpose::STANDARD,
        &general_purpose::STANDARD_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::URL_SAFE_NO_PAD,
    ]
    .iter()
    .find_map(|engine| engine.decode(&encoded).ok())
    .ok_or("Unsupported subscription format.")?;
    let urls = String::from_utf8(decoded).map_err(|_| "Subscription is not UTF-8.")?;
    if urls.trim_start().starts_with('{') {
        return sip008_urls(&urls);
    }
    if !urls.trim_start().starts_with("ss://") {
        return Err("Unsupported subscription format.".into());
    }
    Ok(urls)
}

pub fn subscription(url: &str) -> Result<crate::config::Secret, String> {
    let bytes = zeroize::Zeroizing::new(get(&client()?, url, MAX_SUBSCRIPTION)?);
    let text = std::str::from_utf8(&bytes).map_err(|_| "Subscription is not UTF-8.")?;
    decode_subscription(text).map(crate::config::Secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_text_and_base64_subscriptions() {
        let text = "ss://example\nss://another";
        let encoded = general_purpose::STANDARD.encode(text);
        assert_eq!(decode_subscription(text).unwrap(), text);
        assert_eq!(decode_subscription(&encoded).unwrap(), text);
        assert!(decode_subscription("invalid").is_err());
    }

    #[test]
    fn accepts_sip008_and_preserves_remarks() {
        let json = r#"{"version":1,"servers":[{"id":"example-id","remarks":"Example node","server":"example.org","server_port":8388,"method":"aes-256-gcm","password":"test-only"}]}"#;
        let urls = decode_subscription(json).unwrap();
        let mut profile = crate::config::Profile::default();
        let name = profile.import_url(&urls).unwrap();
        assert_eq!(name.as_deref(), Some("Example node"));
        assert_eq!(profile.address, "example.org:8388");
        assert!(decode_subscription(&json.replace("\"version\":1", "\"version\":2")).is_err());
    }

    #[test]
    fn checks_sha256() {
        let hash = format!("{:x}", Sha256::digest(b"example"));
        assert!(checksum_matches(b"example", &hash));
        assert!(!checksum_matches(b"changed", &hash));
    }
}
