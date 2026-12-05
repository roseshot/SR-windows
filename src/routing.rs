//! Compile GeoSite rules for the current local listeners. GeoIP is reserved for TUN.

use std::fs::File;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use prost::Message;
use serde::{Deserialize, Serialize};
use shadowsocks_service::{acl::AccessControl, config::Config};
use tempfile::NamedTempFile;

const MAX_DATA: u64 = 64 * 1024 * 1024;

// Wire tags match v2fly/v2ray-core/app/router/routercommon/common.proto.
// Unknown protobuf fields are ignored for forward compatibility.
#[derive(Clone, PartialEq, Message)]
struct GeoSiteList {
    #[prost(message, repeated, tag = "1")]
    entry: Vec<GeoSite>,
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

#[derive(Clone, PartialEq, Message)]
struct GeoIpList {
    #[prost(message, repeated, tag = "1")]
    entry: Vec<GeoIp>,
}

#[derive(Clone, PartialEq, Message)]
struct GeoIp {
    #[prost(string, tag = "1")]
    code: String,
    #[prost(message, repeated, tag = "2")]
    cidr: Vec<Cidr>,
    #[prost(bool, tag = "3")]
    inverse_match: bool,
}

#[derive(Clone, PartialEq, Message)]
struct Cidr {
    #[prost(bytes = "vec", tag = "1")]
    ip: Vec<u8>,
    #[prost(uint32, tag = "2")]
    prefix: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultRoute {
    #[default]
    Proxy,
    Direct,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub enabled: bool,
    pub default: DefaultRoute,
    pub direct: Vec<String>,
    pub proxy: Vec<String>,
    pub adaptive: crate::adaptive::Settings,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            enabled: false,
            default: DefaultRoute::Proxy,
            direct: Vec::new(),
            proxy: Vec::new(),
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
    let valid = match name {
        "geoip.dat" => GeoIpList::decode(bytes).is_ok_and(|list| !list.entry.is_empty()),
        "geosite.dat" => GeoSiteList::decode(bytes).is_ok_and(|list| !list.entry.is_empty()),
        _ => false,
    };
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
        self.adaptive.validate()?;
        for selector in self.direct.iter().chain(&self.proxy) {
            let valid = if let Some(code) = selector.strip_prefix("geoip:") {
                valid_code(code)
            } else if let Some(name) = selector.strip_prefix("geosite:") {
                let (code, attribute) = name
                    .split_once('@')
                    .map_or((name, None), |(code, attribute)| (code, Some(attribute)));
                valid_code(code) && attribute.is_none_or(valid_code)
            } else {
                false
            };
            if !valid {
                return Err("Invalid routing category. Use geoip: or geosite: selectors.".into());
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

fn read_limited(file: File, limit: u64) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Unable to read routing data.")?;
    if bytes.len() as u64 > limit {
        return Err("Routing file exceeds its size limit.".into());
    }
    Ok(bytes)
}

fn read_data(directory: &Path, name: &str) -> Result<Vec<u8>, String> {
    let file = File::open(directory.join(name))
        .map_err(|_| format!("Unable to open resources/{name}."))?;
    read_limited(file, MAX_DATA)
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

fn cidr_rule(cidr: &Cidr) -> Result<String, String> {
    let ip = match cidr.ip.as_slice() {
        [a, b, c, d] if cidr.prefix <= 32 => IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)),
        bytes if bytes.len() == 16 && cidr.prefix <= 128 => {
            let bytes: [u8; 16] = bytes.try_into().map_err(|_| "Invalid IPv6 address.")?;
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return Err("Invalid GeoIP CIDR.".into()),
    };
    Ok(format!("{ip}/{}", cidr.prefix))
}

fn append_rules(
    output: &mut impl Write,
    selectors: &[String],
    sites: Option<&GeoSiteList>,
    ips: Option<&GeoIpList>,
) -> Result<(), String> {
    let mut rules = std::collections::BTreeSet::new();
    for selector in selectors {
        if let Some(name) = selector.strip_prefix("geosite:") {
            let (code, attribute) = name
                .split_once('@')
                .map_or((name, None), |(code, attribute)| (code, Some(attribute)));
            let entry = sites
                .and_then(|sites| {
                    sites
                        .entry
                        .iter()
                        .find(|site| site.code.eq_ignore_ascii_case(code))
                })
                .ok_or_else(|| format!("Unknown GeoSite category: {code}"))?;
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
        } else if let Some(code) = selector.strip_prefix("geoip:") {
            let entry = ips
                .and_then(|ips| {
                    ips.entry
                        .iter()
                        .find(|ip| ip.code.eq_ignore_ascii_case(code))
                })
                .ok_or_else(|| format!("Unknown GeoIP category: {code}"))?;
            if entry.inverse_match || entry.cidr.is_empty() {
                return Err("Inverse or empty GeoIP categories are not supported.".into());
            }
            for cidr in &entry.cidr {
                rules.insert(cidr_rule(cidr)?);
            }
        } else {
            return Err("Routing selectors must start with geosite: or geoip:.".into());
        }
    }
    for rule in rules {
        writeln!(output, "{rule}").map_err(|_| "Unable to write native ACL.")?;
    }
    Ok(())
}

// The IP branch is reserved for a future TUN-only, per-listener ACL.
// Never install that ACL globally alongside SOCKS, HTTP or DNS listeners.
fn compile(directory: &Path, policy: &Policy, tun_only: bool) -> Result<NamedTempFile, String> {
    policy.validate()?;
    let selectors = || policy.direct.iter().chain(&policy.proxy);
    let sites = if selectors().any(|rule| rule.starts_with("geosite:")) {
        let bytes = read_data(directory, "geosite.dat")?;
        Some(GeoSiteList::decode(bytes.as_slice()).map_err(|_| "Invalid geosite.dat.")?)
    } else {
        None
    };
    let ips = if tun_only && selectors().any(|rule| rule.starts_with("geoip:")) {
        let bytes = read_data(directory, "geoip.dat")?;
        Some(GeoIpList::decode(bytes.as_slice()).map_err(|_| "Invalid geoip.dat.")?)
    } else {
        None
    };

    let mut acl = NamedTempFile::new().map_err(|_| "Unable to create native ACL.")?;
    let mode = match policy.default {
        DefaultRoute::Proxy => "[proxy_all]",
        DefaultRoute::Direct => "[bypass_all]",
    };
    writeln!(acl, "{mode}\n[bypass_list]").map_err(|_| "Unable to write native ACL.")?;
    let active = |rules: &[String]| -> Vec<String> {
        rules
            .iter()
            .filter(|rule| tun_only || !rule.starts_with("geoip:"))
            .cloned()
            .collect()
    };
    append_rules(&mut acl, &active(&policy.direct), sites.as_ref(), ips.as_ref())?;
    writeln!(acl, "[proxy_list]").map_err(|_| "Unable to write native ACL.")?;
    append_rules(&mut acl, &active(&policy.proxy), sites.as_ref(), ips.as_ref())?;
    acl.flush().map_err(|_| "Unable to flush native ACL.")?;
    Ok(acl)
}

pub fn configure(
    mut config: Config,
    policy: &Policy,
) -> Result<(Config, Option<NamedTempFile>), String> {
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
    // All current listeners are non-TUN. No GeoIP rule or file enters their ACL.
    let acl = compile(&directory, policy, false)?;
    config.acl = Some(
        AccessControl::load_from_file(acl.path()).map_err(|_| "Unable to compile routing ACL.")?,
    );
    Ok((config, Some(acl)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_only_compilation_can_include_ip_rules() {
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
        let ips = GeoIpList {
            entry: vec![GeoIp {
                code: "PRIVATE".into(),
                cidr: vec![Cidr {
                    ip: vec![10, 0, 0, 0],
                    prefix: 8,
                }],
                inverse_match: false,
            }],
        };
        std::fs::write(directory.path().join("geosite.dat"), sites.encode_to_vec()).unwrap();
        std::fs::write(directory.path().join("geoip.dat"), ips.encode_to_vec()).unwrap();
        let policy = Policy {
            enabled: true,
            direct: vec!["geosite:cn@cn".into(), "geoip:private".into()],
            ..Policy::default()
        };
        let file = compile(directory.path(), &policy, true).unwrap();
        let acl = AccessControl::load_from_file(file.path()).unwrap();
        assert_eq!(acl.check_host_in_proxy_list("sub.example.cn"), Some(false));
        assert_eq!(acl.check_host_in_proxy_list("notexample.cn"), None);
        assert!(!acl.check_ip_in_proxy_list(&"10.1.2.3".parse().unwrap()));
        assert!(acl.check_ip_in_proxy_list(&"8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn non_tun_acl_ignores_geoip_without_loading_database() {
        let directory = tempfile::tempdir().unwrap();
        let policy = Policy {
            enabled: true,
            direct: vec!["geoip:private".into()],
            proxy: vec!["geoip:cn".into()],
            ..Policy::default()
        };
        let file = compile(directory.path(), &policy, false).unwrap();
        let acl = AccessControl::load_from_file(file.path()).unwrap();
        assert!(acl.is_ip_empty());
        assert!(acl.check_ip_in_proxy_list(&"10.1.2.3".parse().unwrap()));
        assert!(compile(directory.path(), &policy, true).is_err());
    }

    #[test]
    fn invalid_or_missing_data_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let policy = Policy {
            enabled: true,
            direct: vec!["geosite:cn".into()],
            ..Policy::default()
        };
        assert!(compile(directory.path(), &policy, false).is_err());
        assert!(
            cidr_rule(&Cidr {
                ip: vec![1, 2],
                prefix: 8
            })
            .is_err()
        );
    }

    #[test]
    fn validates_category_editor_input() {
        let policy = Policy {
            direct: parse_selectors("geoip:private, geosite:steam@cn"),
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
