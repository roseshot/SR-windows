//! Compile GeoSite rules; optional domain-scoped GeoIP is handled separately.

use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::Path;

use prost::Message;
use serde::{Deserialize, Serialize};
use shadowsocks_service::{acl::AccessControl, config::Config};
use tempfile::NamedTempFile;

const MAX_DATA: u64 = 64 * 1024 * 1024;
const MAX_ENTRY: u64 = 8 * 1024 * 1024;

// Wire tags match v2fly/v2ray-core/app/router/routercommon/common.proto.
// Unknown protobuf fields are ignored for forward compatibility.
#[cfg(test)]
#[derive(Clone, PartialEq, Message)]
struct GeoSiteList {
    #[prost(message, repeated, tag = "1")]
    entry: Vec<GeoSite>,
}

// Decode only the category name before deciding whether to allocate its domains.
#[derive(Clone, PartialEq, Message)]
struct GeoSiteHeader {
    #[prost(string, tag = "1")]
    code: String,
}

#[derive(Clone, PartialEq, Message)]
struct GeoSite {
    #[prost(string, tag = "1")]
    code: String,
    #[prost(message, repeated, tag = "2")]
    domain: Vec<Domain>,
}

#[derive(Clone, PartialEq, Message)]
struct Domain {
    #[prost(int32, tag = "1")]
    kind: i32,
    #[prost(string, tag = "2")]
    value: String,
    #[prost(message, repeated, tag = "3")]
    attribute: Vec<Attribute>,
}

#[derive(Clone, PartialEq, Message)]
struct Attribute {
    #[prost(string, tag = "1")]
    key: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultRoute {
    #[default]
    Proxy,
    Direct,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub enabled: bool,
    pub default: DefaultRoute,
    pub direct: Vec<String>,
    pub proxy: Vec<String>,
    #[serde(default)]
    pub direct_geoip: bool,
    pub adaptive: crate::adaptive::Settings,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            enabled: false,
            default: DefaultRoute::Proxy,
            direct: Vec::new(),
            proxy: Vec::new(),
            direct_geoip: false,
            adaptive: crate::adaptive::Settings::default(),
        }
    }
}

impl std::fmt::Display for DefaultRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Proxy => "Proxy",
            Self::Direct => "Direct",
        })
    }
}

pub fn validate_data(name: &str, bytes: &[u8]) -> Result<(), String> {
    let valid = name == "geosite.dat"
        && visit_entries(bytes, |entry| {
            GeoSite::decode(entry).map_err(|_| "Invalid GeoSite entry.")?;
            Ok(())
        })
        .is_ok_and(|count| count > 0);
    if valid {
        Ok(())
    } else {
        Err("Invalid routing database.".into())
    }
}

pub fn parse_selectors(value: &str) -> Vec<String> {
    value
        .split(|character: char| character == ',' || character.is_whitespace())
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

impl Policy {
    pub fn validate(&self) -> Result<(), String> {
        if self.adaptive.enabled && (!self.enabled || self.default != DefaultRoute::Proxy) {
            return Err("Adaptive routing requires enabled routing with a proxy default.".into());
        }
        for selector in self.direct.iter().chain(&self.proxy) {
            let valid = if let Some(name) = selector.strip_prefix("geosite:") {
                let (code, attribute) = name
                    .split_once('@')
                    .map_or((name, None), |(code, attribute)| (code, Some(attribute)));
                valid_code(code) && attribute.is_none_or(valid_code)
            } else {
                false
            };
            if !valid {
                return Err(
                    "Invalid routing category. Use geosite: selectors; IP-only GeoIP requires TUN."
                        .into(),
                );
            }
        }
        Ok(())
    }
}

fn valid_code(code: &str) -> bool {
    !code.is_empty()
        && code
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_!".contains(&byte))
}

// The top-level protobuf is a sequence of length-delimited GeoSite messages.
// Read one category at a time, retaining no full database or unrelated domains.
fn read_varint(input: &mut impl Read) -> Result<Option<u64>, String> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let mut byte = [0u8; 1];
        match input.read_exact(&mut byte) {
            Ok(()) => {}
            Err(error) if shift == 0 && error.kind() == io::ErrorKind::UnexpectedEof => {
                return Ok(None);
            }
            Err(_) => return Err("Truncated GeoSite protobuf.".into()),
        }
        if shift == 63 && byte[0] > 1 {
            return Err("Invalid GeoSite varint.".into());
        }
        value |= u64::from(byte[0] & 0x7f) << shift;
        if byte[0] & 0x80 == 0 {
            return Ok(Some(value));
        }
    }
    Err("Invalid GeoSite varint.".into())
}

fn required_varint(input: &mut impl Read) -> Result<u64, String> {
    read_varint(input)?.ok_or_else(|| "Truncated GeoSite protobuf.".into())
}

fn skip_bytes(input: &mut impl Read, length: u64) -> Result<(), String> {
    if length > MAX_DATA {
        return Err("GeoSite field exceeds its size limit.".into());
    }
    let copied = io::copy(&mut input.take(length), &mut io::sink())
        .map_err(|_| "Unable to read GeoSite field.")?;
    if copied != length {
        return Err("Truncated GeoSite field.".into());
    }
    Ok(())
}

pub(crate) fn visit_entries(
    input: impl Read,
    mut visit: impl FnMut(&[u8]) -> Result<(), String>,
) -> Result<usize, String> {
    let mut input = input.take(MAX_DATA + 1);
    let mut count = 0usize;
    while let Some(key) = read_varint(&mut input)? {
        let field = key >> 3;
        let wire = key & 7;
        if field == 0 || field > (1 << 29) - 1 {
            return Err("Invalid GeoSite field number.".into());
        }
        if field == 1 {
            if wire != 2 {
                return Err("Invalid GeoSite entry wire type.".into());
            }
            let length = required_varint(&mut input)?;
            if length > MAX_ENTRY || length >= input.limit() {
                return Err("GeoSite category exceeds its size limit.".into());
            }
            let mut bytes = vec![0; length as usize];
            input
                .read_exact(&mut bytes)
                .map_err(|_| "Truncated GeoSite entry.")?;
            visit(&bytes)?;
            count += 1;
        } else {
            // Preserve ordinary unknown protobuf fields. Obsolete group wire
            // types are rejected rather than recursively allocating or scanning.
            match wire {
                0 => {
                    required_varint(&mut input)?;
                }
                1 => skip_bytes(&mut input, 8)?,
                2 => {
                    let length = required_varint(&mut input)?;
                    skip_bytes(&mut input, length)?;
                }
                5 => skip_bytes(&mut input, 4)?,
                _ => return Err("Unsupported GeoSite wire type.".into()),
            }
        }
    }
    if input.limit() == 0 {
        return Err("Routing file exceeds its size limit.".into());
    }
    Ok(count)
}

fn domain_rule(domain: &Domain) -> Result<String, String> {
    let value = &domain.value;
    if value.is_empty() || !value.is_ascii() || value.bytes().any(|byte| byte.is_ascii_control()) {
        return Err("Invalid or unsupported GeoSite domain.".into());
    }
    // ACL exact/suffix rules use a set and domain tree instead of a large regex set.
    match domain.kind {
        0 => Ok(format!("(?:{})", regex::escape(value))),
        1 => {
            // ACL lowercases regex source. Reject expressions whose semantics might change.
            if *value != value.to_ascii_lowercase() {
                return Err("GeoSite regex is incompatible with native ACL case folding.".into());
            }
            regex::bytes::RegexBuilder::new(value)
                .unicode(false)
                .build()
                .map_err(|_| "Unsupported GeoSite regex.")?;
            Ok(format!("(?:{value})"))
        }
        2 | 3 => {
            if !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
            {
                return Err("Invalid GeoSite hostname.".into());
            }
            let prefix = if domain.kind == 2 { "||" } else { "|" };
            Ok(format!("{prefix}{value}"))
        }
        _ => Err("Unsupported GeoSite domain type.".into()),
    }
}

fn append_rules(
    output: &mut impl Write,
    selectors: &[String],
    directory: &Path,
) -> Result<(), String> {
    if selectors.is_empty() {
        return Ok(());
    }
    let selections = selectors
        .iter()
        .map(|selector| {
            let name = selector
                .strip_prefix("geosite:")
                .ok_or("Routing selectors must start with geosite:.")?;
            Ok(name
                .split_once('@')
                .map_or((name, None), |(code, attribute)| (code, Some(attribute))))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let mut found = vec![false; selections.len()];
    let mut rules = std::collections::BTreeSet::new();
    let file = File::open(directory.join("geosite.dat"))
        .map_err(|_| "Unable to open resources/geosite.dat.")?;
    visit_entries(BufReader::new(file), |bytes| {
        let header = GeoSiteHeader::decode(bytes).map_err(|_| "Invalid GeoSite category.")?;
        if !selections
            .iter()
            .enumerate()
            .any(|(index, (code, _))| !found[index] && header.code.eq_ignore_ascii_case(code))
        {
            return Ok(());
        }
        let entry = GeoSite::decode(bytes).map_err(|_| "Invalid GeoSite entry.")?;
        for (index, (code, attribute)) in selections.iter().enumerate() {
            if found[index] || !entry.code.eq_ignore_ascii_case(code) {
                continue;
            }
            let mut matched = false;
            for domain in &entry.domain {
                if attribute.is_some_and(|attribute| {
                    !domain
                        .attribute
                        .iter()
                        .any(|item| item.key.eq_ignore_ascii_case(attribute))
                }) {
                    continue;
                }
                matched = true;
                rules.insert(domain_rule(domain)?);
            }
            if !matched {
                return Err("GeoSite selector matched no domains.".into());
            }
            // Preserve the first matching category, including duplicate codes.
            found[index] = true;
        }
        Ok(())
    })?;
    if let Some(index) = found.iter().position(|matched| !matched) {
        return Err(format!("Unknown GeoSite category: {}", selections[index].0));
    }
    for rule in rules {
        writeln!(output, "{rule}").map_err(|_| "Unable to write native ACL.")?;
    }
    Ok(())
}

fn compile(directory: &Path, policy: &Policy) -> Result<NamedTempFile, String> {
    policy.validate()?;
    let mut acl = NamedTempFile::new().map_err(|_| "Unable to create native ACL.")?;
    let mode = match policy.default {
        DefaultRoute::Proxy => "[proxy_all]",
        DefaultRoute::Direct => "[bypass_all]",
    };
    writeln!(acl, "{mode}\n[bypass_list]").map_err(|_| "Unable to write native ACL.")?;
    append_rules(&mut acl, &policy.direct, directory)?;
    writeln!(acl, "[proxy_list]").map_err(|_| "Unable to write native ACL.")?;
    append_rules(&mut acl, &policy.proxy, directory)?;
    acl.flush().map_err(|_| "Unable to flush native ACL.")?;
    Ok(acl)
}

pub fn configure(
    mut config: Config,
    policy: &Policy,
) -> Result<(Config, Option<NamedTempFile>), String> {
    policy.validate()?;
    if !policy.enabled {
        return Ok((config, None));
    }
    let needs_sites = policy
        .direct
        .iter()
        .chain(&policy.proxy)
        .any(|rule| rule.starts_with("geosite:"));
    let directory = if needs_sites {
        crate::resources::active(&crate::resources::root()?)?
    } else {
        std::path::PathBuf::new()
    };
    // General IP-only GeoIP is not part of the domain policy.
    let acl = compile(&directory, policy)?;
    config.acl = Some(
        AccessControl::load_from_file(acl.path()).map_err(|_| "Unable to compile routing ACL.")?,
    );
    Ok((config, Some(acl)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geosite_compilation_uses_domain_rules_only() {
        let directory = tempfile::tempdir().unwrap();
        let sites = GeoSiteList {
            entry: vec![GeoSite {
                code: "CN".into(),
                domain: vec![Domain {
                    kind: 2,
                    value: "example.cn".into(),
                    attribute: vec![Attribute { key: "cn".into() }],
                }],
            }],
        };
        std::fs::write(directory.path().join("geosite.dat"), sites.encode_to_vec()).unwrap();
        let policy = Policy {
            enabled: true,
            direct: vec!["geosite:cn@cn".into()],
            ..Policy::default()
        };
        let file = compile(directory.path(), &policy).unwrap();
        let acl = AccessControl::load_from_file(file.path()).unwrap();
        assert_eq!(acl.check_host_in_proxy_list("sub.example.cn"), Some(false));
        assert_eq!(acl.check_host_in_proxy_list("notexample.cn"), None);
        assert!(acl.is_ip_empty());
        assert!(acl.check_ip_in_proxy_list(&"10.1.2.3".parse().unwrap()));
        assert!(acl.check_ip_in_proxy_list(&"8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn scans_only_selected_categories_and_preserves_first_match() {
        let directory = tempfile::tempdir().unwrap();
        let site = |code: &str, host: &str| GeoSite {
            code: code.into(),
            domain: vec![Domain {
                kind: 3,
                value: host.into(),
                attribute: Vec::new(),
            }],
        };
        let sites = GeoSiteList {
            entry: vec![
                site("UNUSED", "unused.example"),
                site("CN", "first.example"),
                site("CN", "duplicate.example"),
                site("PROXY", "proxy.example"),
            ],
        };
        let mut bytes = sites.encode_to_vec();
        // Unknown top-level field 2, varint.
        bytes.extend_from_slice(&[0x10, 0x01]);
        assert!(validate_data("geosite.dat", &bytes).is_ok());
        std::fs::write(directory.path().join("geosite.dat"), bytes).unwrap();
        let policy = Policy {
            enabled: true,
            direct: vec!["geosite:cn".into()],
            proxy: vec!["geosite:proxy".into()],
            ..Policy::default()
        };
        let acl = compile(directory.path(), &policy).unwrap();
        let acl = AccessControl::load_from_file(acl.path()).unwrap();
        assert_eq!(acl.check_host_in_proxy_list("first.example"), Some(false));
        assert_eq!(acl.check_host_in_proxy_list("duplicate.example"), None);
        assert_eq!(acl.check_host_in_proxy_list("unused.example"), None);
        assert_eq!(acl.check_host_in_proxy_list("proxy.example"), Some(true));
    }

    #[test]
    fn rejects_truncated_or_oversized_category_before_allocation() {
        for bytes in [
            vec![0x0a, 0x02, 0x00],
            vec![0x0a, 0x81, 0x80, 0x80, 0x04],
            vec![0x0a, 0x80],
            vec![0x00],
        ] {
            assert!(visit_entries(bytes.as_slice(), |_| Ok(())).is_err());
            assert!(validate_data("geosite.dat", &bytes).is_err());
        }
    }

    #[test]
    fn non_tun_policy_rejects_geoip_selectors() {
        let directory = tempfile::tempdir().unwrap();
        let policy = Policy {
            enabled: true,
            direct: vec!["geoip:private".into()],
            proxy: vec!["geoip:cn".into()],
            ..Policy::default()
        };
        assert!(policy.validate().is_err());
        assert!(compile(directory.path(), &policy).is_err());
    }

    #[test]
    fn invalid_or_missing_data_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let policy = Policy {
            enabled: true,
            direct: vec!["geosite:cn".into()],
            ..Policy::default()
        };
        assert!(compile(directory.path(), &policy).is_err());
    }

    #[test]
    fn validates_category_editor_input() {
        let policy = Policy {
            direct: parse_selectors("geosite:cn, geosite:steam@cn"),
            proxy: parse_selectors("geosite:geolocation-!cn"),
            ..Policy::default()
        };
        assert!(policy.validate().is_ok());
        let invalid = Policy {
            direct: parse_selectors("geosite:cn@"),
            ..Policy::default()
        };
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn domain_types_preserve_matching_boundaries() {
        for (kind, expected) in [
            (0, "(?:example\\.org)"),
            (2, "||example.org"),
            (3, "|example.org"),
        ] {
            let domain = Domain {
                kind,
                value: "example.org".into(),
                attribute: Vec::new(),
            };
            assert_eq!(domain_rule(&domain).unwrap(), expected);
        }
    }
}
