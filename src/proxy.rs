//! Manage saved proxy identities independently of the active local worker.

use crate::config::{Profile, parse_port};

#[derive(Clone)]
pub struct Proxy {
    pub id: u64,
    pub name: String,
    pub profile: Profile,
}

#[derive(Clone)]
pub struct ProxyList {
    pub proxies: Vec<Proxy>,
    pub selected: Option<u64>,
    pub socks_port: String,
    pub http_port: String,
    #[cfg(windows)]
    pub routing: crate::routing::Policy,
    #[cfg(windows)]
    pub system_proxy: bool,
    #[cfg(windows)]
    pub start_minimized: bool,
    #[cfg(windows)]
    pub start_proxy_on_login: bool,
}

impl Default for ProxyList {
    fn default() -> Self {
        Self {
            proxies: Vec::new(),
            selected: None,
            socks_port: "1080".into(),
            http_port: "1081".into(),
            #[cfg(windows)]
            routing: crate::routing::Policy::default(),
            #[cfg(windows)]
            system_proxy: false,
            #[cfg(windows)]
            start_minimized: false,
            #[cfg(windows)]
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

    pub fn validate(&self) -> Result<(), String> {
        let socks = parse_port(&self.socks_port, "SOCKS5")?;
        let http = parse_port(&self.http_port, "HTTP")?;
        if socks == http {
            return Err("SOCKS5 and HTTP ports must be different.".into());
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

    pub fn import(&mut self, urls: &str) -> Result<usize, String> {
        // Stage the batch so invalid input cannot leave a partial import.
        let mut staged = self.clone();
        let mut count = 0;
        for url in urls.split_whitespace() {
            let mut profile = Profile::default();
            profile.import_url(url)?;
            staged.add("", &profile)?;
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
    fn invalid_import_does_not_change_list() {
        let mut list = ProxyList::default();
        list.add("First", &profile()).unwrap();
        assert!(list.import("invalid").is_err());
        assert_eq!(list.proxies.len(), 1);
    }
}
