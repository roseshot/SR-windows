//! Manage saved proxy identities independently of the active local worker.

use crate::config::{LocalAuth, Profile, Secret, parse_port};

#[derive(Clone)]
pub struct Proxy {
    pub id: u64,
    pub name: String,
    pub profile: Profile,
    pub subscription: Option<Secret>,
}

#[derive(Clone)]
pub struct ProxyList {
    pub proxies: Vec<Proxy>,
    pub selected: Option<u64>,
    pub socks_port: String,
    pub http_port: String,
    pub local_auth: LocalAuth,
    pub local_proxy: bool,
    pub routing: crate::routing::Policy,
    pub dns: crate::dns::Settings,
    pub tun: crate::tun_ingress::Settings,
    pub system_proxy: bool,
    pub start_minimized: bool,
    pub start_proxy_on_login: bool,
}

impl Default for ProxyList {
    fn default() -> Self {
        Self {
            proxies: Vec::new(),
            selected: None,
            socks_port: "1080".into(),
            http_port: "1081".into(),
            local_auth: LocalAuth::default(),
            local_proxy: false,
            routing: crate::routing::Policy::default(),
            dns: crate::dns::Settings::default(),
            tun: crate::tun_ingress::Settings {
                enabled: true,
                automatic: true,
                ..Default::default()
            },
            system_proxy: false,
            start_minimized: false,
            start_proxy_on_login: false,
        }
    }
}

impl ProxyList {
    pub fn get(&self, id: u64) -> Option<&Proxy> {
        self.proxies.iter().find(|proxy| proxy.id == id)
    }

    pub fn active(&self) -> Option<&Proxy> {
        self.selected.and_then(|id| self.get(id))
    }

    pub fn with_ports(&self, profile: &Profile) -> Profile {
        Profile {
            socks_port: self.socks_port.clone(),
            http_port: self.http_port.clone(),
            ..profile.clone()
        }
    }

    pub fn build(&self, profile: &Profile) -> Result<shadowsocks_service::config::Config, String> {
        self.local_auth.validate()?;
        let mut config = self.with_ports(profile).build()?;
        if !self.local_proxy {
            config.local.clear();
        }
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), String> {
        let socks = parse_port(&self.socks_port, "SOCKS5")?;
        let http = parse_port(&self.http_port, "HTTP")?;
        self.local_auth.validate()?;
        self.routing.validate()?;
        self.dns.validate(socks, http)?;
        self.tun.validate(self.system_proxy)?;
        if !self.tun.enabled && !self.local_proxy {
            return Err("Enable the system tunnel or optional loopback proxies.".into());
        }
        if self.system_proxy && !self.local_proxy {
            return Err("System proxy requires the optional loopback proxy listeners.".into());
        }
        let mut ids = std::collections::HashSet::new();
        for proxy in &self.proxies {
            if proxy.id == 0 || proxy.id > i64::MAX as u64 || !ids.insert(proxy.id) {
                return Err("Proxy IDs must be unique and nonzero.".into());
            }
            if proxy.name.trim().is_empty() {
                return Err("Proxy names must not be empty.".into());
            }
            self.with_ports(&proxy.profile).build()?;
        }
        if self.proxies.is_empty() != self.selected.is_none()
            || self.selected.is_some_and(|id| self.get(id).is_none())
        {
            return Err("Invalid selected proxy ID.".into());
        }
        Ok(())
    }

    pub fn add(&mut self, name: &str, profile: &Profile) -> Result<(), String> {
        let id = self
            .proxies
            .iter()
            .map(|proxy| proxy.id)
            .max()
            .unwrap_or(0)
            .checked_add(1)
            .filter(|id| *id <= i64::MAX as u64)
            .ok_or("No more proxy IDs are available.")?;
        let profile = self.with_ports(profile);
        profile.build()?;
        self.proxies.push(Proxy {
            id,
            name: if name.trim().is_empty() {
                format!("Proxy {id}")
            } else {
                name.trim().to_owned()
            },
            profile,
            subscription: None,
        });
        self.selected = Some(id);
        Ok(())
    }

    pub fn update(&mut self, name: &str, profile: &Profile) -> Result<(), String> {
        let profile = self.with_ports(profile);
        profile.build()?;
        let proxy = self
            .proxies
            .iter_mut()
            .find(|proxy| Some(proxy.id) == self.selected)
            .ok_or("Select a proxy first.")?;
        if !name.trim().is_empty() {
            proxy.name = name.trim().to_owned();
        }
        proxy.profile = profile;
        // A manually edited node no longer belongs to a remotely managed list.
        proxy.subscription = None;
        Ok(())
    }

    pub fn remove_selected(&mut self) {
        self.proxies.retain(|proxy| Some(proxy.id) != self.selected);
        self.selected = self.proxies.first().map(|proxy| proxy.id);
    }

    pub fn move_selected(&mut self, up: bool) {
        let Some(index) = self
            .proxies
            .iter()
            .position(|proxy| Some(proxy.id) == self.selected)
        else {
            return;
        };
        let destination = if up {
            index.checked_sub(1)
        } else if index + 1 < self.proxies.len() {
            Some(index + 1)
        } else {
            None
        };
        if let Some(destination) = destination {
            self.proxies.swap(index, destination);
        }
    }

    pub fn sync_subscription(&mut self, source: &str, urls: &str) -> Result<usize, String> {
        if !source.starts_with("https://") {
            return Err("Subscription sources must use HTTPS.".into());
        }
        let belongs = |proxy: &Proxy| {
            proxy
                .subscription
                .as_ref()
                .is_some_and(|url| url.0 == source)
        };
        // Stage validation before modifying the saved list. Unchanged nodes keep their
        // IDs and names; newly imported nodes get IDs above the current high-water mark.
        let mut incoming = Self {
            socks_port: self.socks_port.clone(),
            http_port: self.http_port.clone(),
            ..Self::default()
        };
        incoming.import(urls)?;
        let mut next_id = self.proxies.iter().map(|proxy| proxy.id).max().unwrap_or(0);
        let mut replacement: Vec<Proxy> = Vec::new();
        for mut proxy in incoming.proxies {
            let same = |candidate: &Proxy| {
                candidate.profile.address == proxy.profile.address
                    && candidate.profile.method == proxy.profile.method
                    && candidate.profile.password.0 == proxy.profile.password.0
            };
            if replacement.iter().any(same) {
                continue;
            }
            if let Some(existing) = self.proxies.iter().filter(|p| belongs(p)).find(|p| same(p)) {
                proxy.id = existing.id;
                proxy.name.clone_from(&existing.name);
            } else {
                next_id = next_id
                    .checked_add(1)
                    .filter(|id| *id <= i64::MAX as u64)
                    .ok_or("No more proxy IDs are available.")?;
                if proxy.name == format!("Proxy {}", proxy.id) {
                    proxy.name = format!("Proxy {next_id}");
                }
                proxy.id = next_id;
            }
            proxy.subscription = Some(Secret(source.into()));
            replacement.push(proxy);
        }
        let count = replacement.len();
        let mut staged = self.clone();
        staged.proxies.retain(|proxy| !belongs(proxy));
        staged.proxies.extend(replacement);
        if staged.active().is_none() {
            staged.selected = staged.proxies.first().map(|proxy| proxy.id);
        }
        staged.validate()?;
        *self = staged;
        Ok(count)
    }

    pub fn import(&mut self, urls: &str) -> Result<usize, String> {
        // Stage the batch so invalid input cannot leave a partial import.
        let mut staged = self.clone();
        let mut count = 0;
        for url in urls.split_whitespace() {
            let mut profile = Profile::default();
            let name = profile.import_url(url)?.unwrap_or_default();
            staged.add(&name, &profile)?;
            count += 1;
        }
        if count == 0 {
            return Err("Enter at least one Shadowsocks URL.".into());
        }
        *self = staged;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Secret;

    fn profile() -> Profile {
        Profile {
            address: "127.0.0.1:8388".into(),
            password: Secret("test-only".into()),
            ..Profile::default()
        }
    }

    #[test]
    fn new_profiles_use_automatic_tun_without_loopback_proxy_listeners() {
        let mut list = ProxyList::default();
        assert!(list.tun.enabled);
        assert!(list.tun.automatic);
        assert!(list.tun.outbound_interface.is_empty());
        assert!(!list.local_proxy);
        list.add("First", &profile()).unwrap();
        list.validate().unwrap();
        assert!(list.build(&profile()).unwrap().local.is_empty());

        list.local_proxy = true;
        assert_eq!(list.build(&profile()).unwrap().local.len(), 2);
        list.tun.enabled = false;
        list.validate().unwrap();
        list.local_proxy = false;
        assert!(list.validate().is_err());
        list.tun.enabled = true;
        list.system_proxy = true;
        assert!(list.validate().is_err());
    }

    #[test]
    fn selection_survives_reordering() {
        let mut list = ProxyList::default();
        list.add("First", &profile()).unwrap();
        list.add("Second", &profile()).unwrap();
        let selected = list.selected;
        list.move_selected(true);
        assert_eq!(Some(list.proxies[0].id), selected);
        assert_eq!(list.selected, selected);
        list.remove_selected();
        assert_eq!(list.active().unwrap().name, "First");
    }

    #[test]
    fn subscription_refresh_keeps_manual_nodes_and_stable_ids() {
        let mut list = ProxyList::default();
        list.add("Manual", &profile()).unwrap();
        let manual = list.selected.unwrap();
        let first = profile().export_url().unwrap();
        let mut second = profile();
        second.address = "127.0.0.1:8389".into();
        let second = second.export_url().unwrap();
        let source = "https://example.org/subscription";
        list.sync_subscription(source, &first).unwrap();
        let managed = list.proxies[1].id;
        list.sync_subscription(source, &format!("{first} {second}"))
            .unwrap();
        assert_eq!(list.proxies.len(), 3);
        assert!(list.get(managed).is_some());
        list.sync_subscription(source, &second).unwrap();
        assert_eq!(list.proxies.len(), 2);
        assert!(list.get(manual).is_some());
        assert!(list.get(managed).is_none());
        assert!(list.sync_subscription(source, "invalid").is_err());
        assert_eq!(list.proxies.len(), 2);
    }

    #[test]
    fn invalid_import_does_not_change_list() {
        let mut list = ProxyList::default();
        list.add("First", &profile()).unwrap();
        assert!(list.import("invalid").is_err());
        assert_eq!(list.proxies.len(), 1);
    }
}
