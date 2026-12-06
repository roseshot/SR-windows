//! Iced state and messages. Network work never runs on the GUI thread.

use std::time::Duration;

use iced::widget::{button, column, container, pick_list, row, scrollable, text, text_input};
use iced::{Element, Fill, Subscription, Task, window};

use crate::config::{METHODS, Profile, Secret};
use crate::proxy::ProxyList;
use crate::service::{Event, Worker};

#[derive(Debug, Clone)]
pub enum Message {
    Name(String),
    SelectProxy(u64),
    AddProxy,
    UpdateProxy,
    RemoveProxy,
    DuplicateProxy,
    MoveProxy(bool),
    NewDraft,
    Address(String),
    Password(Secret),
    Method(&'static str),
    SocksPort(String),
    HttpPort(String),
    LocalUsername(String),
    LocalPassword(Secret),
    ApplyLocalAuth,
    ShareUrl(Secret),
    Import,
    Export,
    TestProxy(u64),
    LatencyResult(u64, u64, Option<u128>),
    SubscriptionUrl(Secret),
    FetchSubscription,
    RefreshSubscription,
    SubscriptionResult(Secret, Result<Secret, String>),
    UpdateRules,
    RulesUpdated(Result<(), String>),
    RoutingEnabled(bool),
    DirectGeoip(bool),
    #[cfg(windows)]
    SystemProxy(bool),
    #[cfg(windows)]
    StartOnLogin(bool),
    #[cfg(windows)]
    StartMinimized(bool),
    StartProxyOnLogin(bool),
    DefaultRoute(crate::routing::DefaultRoute),
    DirectRules(String),
    ProxyRules(String),
    ApplyRules,
    DnsEnabled(bool),
    TunEnabled(bool),
    LocalProxy(bool),
    TunAutomatic(bool),
    TunIpv6(bool),
    #[cfg(target_os = "linux")]
    TunKillSwitch(bool),
    TunOutboundInterface(String),
    DirectEcs(String),
    ProxyEcs(String),
    ApplyEcs,
    ResetLearning,
    Start,
    Stop,
    Tick,
    Opened(window::Id),
    CloseRequested(window::Id),
    Hide,
    Quit,
    #[cfg(windows)]
    ProxySettings,
    SaveProfile,
    LoadProfile,
    DeleteProfile,
}

#[derive(Default, PartialEq, Eq)]
enum Status {
    #[default]
    Idle,
    Starting,
    Running,
    Reconnecting,
    #[cfg(target_os = "linux")]
    Blocked,
    Stopping,
}

#[derive(Default)]
pub struct App {
    profile: Profile,
    name: String,
    proxies: ProxyList,
    local_username: String,
    local_password: Secret,
    pending_switch: Option<u64>,
    auto_save: bool,
    share_url: Secret,
    latency: std::collections::HashMap<u64, String>,
    probe_generation: u64,
    subscription_url: Secret,
    downloading: bool,
    direct_rules: String,
    proxy_rules: String,
    direct_ecs: String,
    proxy_ecs: String,
    worker: Option<Worker>,
    traffic: crate::traffic::Traffic,
    #[cfg(windows)]
    memory: crate::memory::Memory,
    #[cfg(windows)]
    login_registered: bool,
    #[cfg(windows)]
    recovery_failed: bool,
    startup_pending: bool,
    status: Status,
    notice: String,
    window: Option<window::Id>,
    quitting: bool,
    #[cfg(windows)]
    tray: Option<crate::tray::Tray>,
}

impl App {
    pub fn new() -> Self {
        let mut app = Self::default();
        match crate::storage::load() {
            Ok(Some(list)) => {
                app.proxies = list;
                app.auto_save = true;
                app.sync_draft();
                app.notice = "Configuration loaded.".into();
            }
            Ok(None) => {}
            Err(error) => app.notice = error,
        }
        #[cfg(windows)]
        if let Err(error) = crate::system_proxy::recover() {
            app.notice = error;
            app.recovery_failed = true;
        }
        app.startup_pending = std::env::args_os().any(|arg| arg == "--startup");
        #[cfg(windows)]
        {
            match crate::startup::enabled() {
                Ok(enabled) => app.login_registered = enabled,
                Err(error) => app.notice = error,
            }
        }
        app
    }

    fn sync_draft(&mut self) {
        self.local_username
            .clone_from(&self.proxies.local_auth.username);
        self.local_password = self.proxies.local_auth.password.clone();
        self.direct_rules = self.proxies.routing.direct.join(", ");
        self.proxy_rules = self.proxies.routing.proxy.join(", ");
        self.direct_ecs = self.proxies.dns.direct_ecs.clone();
        self.proxy_ecs = self.proxies.dns.proxy_ecs.clone();
        if let Some(proxy) = self.proxies.active() {
            self.name = proxy.name.clone();
            self.profile = proxy.profile.clone();
        } else {
            self.name.clear();
            self.profile = Profile::default();
        }
    }

    fn changed(&mut self, notice: &str) {
        self.notice = notice.into();
        self.invalidate_probes();
        if self.auto_save
            && let Err(error) = crate::storage::save(&self.proxies)
        {
            self.notice = format!("{notice} Auto-save failed: {error}");
        }
    }

    fn invalidate_probes(&mut self) {
        // A deleted node ID can be reused; discard results from earlier list snapshots.
        self.probe_generation = self.probe_generation.wrapping_add(1);
        self.latency.clear();
    }

    fn start_selected(&mut self) {
        let result = self
            .proxies
            .active()
            .ok_or_else(|| "Add or select a proxy first.".to_owned())
            .and_then(|proxy| self.proxies.build(&proxy.profile))
            .and_then(|mut config| {
                #[cfg(windows)]
                let port = if self.proxies.system_proxy {
                    Some(crate::config::parse_port(&self.proxies.http_port, "HTTP")?)
                } else {
                    None
                };
                #[cfg(not(windows))]
                let port = None;
                self.proxies.dns.apply(
                    &mut config,
                    crate::config::parse_port(&self.proxies.socks_port, "SOCKS5")?,
                    crate::config::parse_port(&self.proxies.http_port, "HTTP")?,
                )?;
                Worker::start(
                    config,
                    self.proxies.local_auth.clone(),
                    self.proxies.dns.clone(),
                    self.proxies.routing.clone(),
                    port,
                    self.proxies.tun.clone(),
                )
            });
        match result {
            Ok(worker) => {
                self.worker = Some(worker);
                self.status = Status::Starting;
            }
            Err(error) => self.notice = error,
        }
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let events = [
            window::open_events().map(Message::Opened),
            window::close_requests().map(Message::CloseRequested),
            iced::time::every(Duration::from_millis(250)).map(|_| Message::Tick),
        ];
        Subscription::batch(events)
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Name(value) if self.worker.is_none() => self.name = value,
            Message::NewDraft if self.worker.is_none() => {
                self.name.clear();
                self.profile = Profile::default();
                self.notice = "Enter a new proxy, then select Add.".into();
            }
            Message::SelectProxy(id)
                if !self.quitting
                    && self.proxies.get(id).is_some()
                    && self.proxies.selected != Some(id) =>
            {
                if self.worker.is_none() {
                    self.proxies.selected = Some(id);
                    self.sync_draft();
                    self.changed("Proxy selected.");
                } else if self.status == Status::Running
                    && self.pending_switch.is_none()
                    && let (Some(worker), Some(proxy)) = (&self.worker, self.proxies.get(id))
                {
                    let result = self
                        .proxies
                        .build(&proxy.profile)
                        .and_then(|config| worker.switch(id, config));
                    match result {
                        Ok(()) => {
                            self.pending_switch = Some(id);
                            self.notice = "Switching proxy...".into();
                        }
                        Err(error) => self.notice = error,
                    }
                }
            }
            Message::AddProxy if self.worker.is_none() => {
                match self.proxies.add(&self.name, &self.profile) {
                    Ok(()) => {
                        self.sync_draft();
                        self.changed("Proxy added.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::UpdateProxy if self.worker.is_none() => {
                match self.proxies.update(&self.name, &self.profile) {
                    Ok(()) => {
                        self.sync_draft();
                        self.changed("Proxy updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::RemoveProxy if self.worker.is_none() => {
                self.proxies.remove_selected();
                self.sync_draft();
                self.changed("Proxy removed.");
            }
            Message::DuplicateProxy if self.worker.is_none() => {
                if let Some(proxy) = self.proxies.active() {
                    let name = format!("{} copy", proxy.name);
                    let profile = proxy.profile.clone();
                    match self.proxies.add(&name, &profile) {
                        Ok(()) => {
                            self.sync_draft();
                            self.changed("Proxy duplicated.");
                        }
                        Err(error) => self.notice = error,
                    }
                }
            }
            Message::MoveProxy(up) if self.worker.is_none() => {
                self.proxies.move_selected(up);
                self.changed("Proxy order updated.");
            }
            Message::Address(value) if self.worker.is_none() => self.profile.address = value,
            Message::Password(value) if self.worker.is_none() => self.profile.password = value,
            Message::Method(value) if self.worker.is_none() => self.profile.method = value,
            Message::SocksPort(value) if self.worker.is_none() => self.proxies.socks_port = value,
            Message::HttpPort(value) if self.worker.is_none() => self.proxies.http_port = value,
            Message::LocalUsername(value) if self.worker.is_none() => self.local_username = value,
            Message::LocalPassword(value) if self.worker.is_none() => self.local_password = value,
            Message::ApplyLocalAuth if self.worker.is_none() => {
                let auth = crate::config::LocalAuth {
                    username: self.local_username.clone(),
                    password: self.local_password.clone(),
                };
                match auth.validate() {
                    Ok(()) => {
                        self.proxies.local_auth = auth;
                        self.changed("Local proxy authentication updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::ShareUrl(value) if self.worker.is_none() => self.share_url = value,
            Message::Import if self.worker.is_none() => {
                match self.proxies.import(&self.share_url.0) {
                    Ok(count) => {
                        self.share_url.0.clear();
                        self.sync_draft();
                        self.changed(&format!("Imported {count} proxy(s)."));
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::SaveProfile if self.worker.is_none() => {
                match crate::storage::save(&self.proxies) {
                    Ok(()) => {
                        self.auto_save = true;
                        self.notice = "Configuration saved. Auto-save enabled.".into();
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::LoadProfile if self.worker.is_none() => {
                self.notice = match crate::storage::load() {
                    Ok(Some(list)) => {
                        self.invalidate_probes();
                        self.proxies = list;
                        self.auto_save = true;
                        self.sync_draft();
                        "Configuration loaded.".into()
                    }
                    Ok(None) => "No config.toml found beside the executable.".into(),
                    Err(error) => error,
                };
            }
            Message::DeleteProfile if self.worker.is_none() => {
                self.notice = match crate::storage::delete() {
                    Ok(()) => {
                        self.auto_save = false;
                        "Saved configuration deleted. Auto-save disabled.".into()
                    }
                    Err(error) => error,
                };
            }
            Message::Export => {
                if let Some(proxy) = self.proxies.active() {
                    match proxy.profile.export_url() {
                        Ok(url) => {
                            self.notice = "Share URL copied. It contains credentials.".into();
                            return iced::clipboard::write(url);
                        }
                        Err(error) => self.notice = error,
                    }
                }
            }
            Message::TestProxy(id) => {
                if let Some(proxy) = self.proxies.get(id) {
                    let profile = proxy.profile.clone();
                    let generation = self.probe_generation;
                    self.latency.insert(id, "Testing".into());
                    return Task::perform(crate::probe::latency(profile), move |result| {
                        Message::LatencyResult(id, generation, result)
                    });
                }
            }
            Message::LatencyResult(id, generation, result) => {
                if generation == self.probe_generation
                    && self.proxies.get(id).is_some()
                    && self.latency.contains_key(&id)
                {
                    self.latency.insert(
                        id,
                        result.map_or_else(|| "Unavailable".into(), |ms| format!("{ms} ms")),
                    );
                }
            }
            Message::SubscriptionUrl(url) => self.subscription_url = url,
            Message::RefreshSubscription if self.worker.is_none() && !self.downloading => {
                if let Some(source) = self.proxies.active().and_then(|p| p.subscription.as_ref()) {
                    self.subscription_url = source.clone();
                    return self.update(Message::FetchSubscription);
                }
            }
            Message::FetchSubscription if self.worker.is_none() && !self.downloading => {
                self.downloading = true;
                let url = Secret(self.subscription_url.0.trim().to_owned());
                let source = url.clone();
                return Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || crate::downloads::subscription(&url.0))
                            .await
                            .map_err(|_| "Subscription download failed.".to_owned())?
                    },
                    move |result| Message::SubscriptionResult(source.clone(), result),
                );
            }
            Message::SubscriptionResult(source, result) => {
                self.downloading = false;
                self.notice = match result
                    .and_then(|urls| self.proxies.sync_subscription(&source.0, &urls.0))
                {
                    Ok(count) => {
                        self.subscription_url.0.clear();
                        self.sync_draft();
                        self.changed(&format!("Synchronized {count} subscription proxies."));
                        return Task::none();
                    }
                    Err(error) => error,
                };
            }
            Message::UpdateRules if self.worker.is_none() && !self.downloading => {
                self.downloading = true;
                let include_geoip = self.proxies.routing.direct_geoip;
                return Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            crate::downloads::update_rules(include_geoip)
                        })
                        .await
                        .map_err(|_| "Routing update failed.".to_owned())?
                    },
                    Message::RulesUpdated,
                );
            }
            Message::RulesUpdated(result) => {
                self.downloading = false;
                self.notice = result
                    .map(|()| "Routing databases updated.".into())
                    .unwrap_or_else(|error| error);
            }
            #[cfg(windows)]
            Message::StartOnLogin(enabled) if self.worker.is_none() => {
                self.notice = match crate::startup::set_enabled(enabled) {
                    Ok(()) => {
                        self.login_registered = enabled;
                        "Windows startup registration updated.".into()
                    }
                    Err(error) => error,
                };
            }
            #[cfg(windows)]
            Message::StartMinimized(enabled) if self.worker.is_none() => {
                self.proxies.start_minimized = enabled;
                self.changed("Startup window setting updated.");
            }
            Message::StartProxyOnLogin(enabled) if self.worker.is_none() => {
                self.proxies.start_proxy_on_login = enabled;
                self.changed("Startup proxy setting updated.");
            }
            #[cfg(windows)]
            Message::SystemProxy(enabled) if self.worker.is_none() => {
                let mut staged = self.proxies.clone();
                staged.system_proxy = enabled;
                match staged.validate() {
                    Ok(()) => {
                        self.proxies = staged;
                        self.changed("System proxy setting updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::RoutingEnabled(enabled) if self.worker.is_none() => {
                self.proxies.routing.enabled = enabled;
                self.changed("Routing setting updated.");
            }
            Message::DirectGeoip(enabled) if self.worker.is_none() => {
                self.proxies.routing.direct_geoip = enabled;
                self.changed(
                    "Direct domain GeoIP option updated. Update routing databases if needed.",
                );
            }
            Message::TunOutboundInterface(value) if self.worker.is_none() => {
                self.proxies.tun.outbound_interface = value;
            }
            Message::LocalProxy(enabled) if self.worker.is_none() => {
                let mut staged = self.proxies.clone();
                staged.local_proxy = enabled;
                match staged.validate() {
                    Ok(()) => {
                        self.proxies = staged;
                        self.changed("Optional loopback proxy setting updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::TunEnabled(enabled) if self.worker.is_none() => {
                let mut staged = self.proxies.clone();
                staged.tun.enabled = enabled;
                match staged.validate() {
                    Ok(()) => {
                        self.proxies = staged;
                        self.changed("TUN setting updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::TunAutomatic(automatic) if self.worker.is_none() => {
                let mut staged = self.proxies.clone();
                staged.tun.automatic = automatic;
                match staged.validate() {
                    Ok(()) => {
                        self.proxies = staged;
                        self.changed("Automatic TUN capture setting updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            #[cfg(target_os = "linux")]
            Message::TunKillSwitch(enabled) if self.worker.is_none() => {
                let mut staged = self.proxies.clone();
                staged.tun.kill_switch = enabled;
                match staged.validate() {
                    Ok(()) => {
                        self.proxies = staged;
                        self.changed("Kill Switch setting updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::TunIpv6(ipv6) if self.worker.is_none() => {
                let mut staged = self.proxies.clone();
                staged.tun.ipv6 = ipv6;
                match staged.validate() {
                    Ok(()) => {
                        self.proxies = staged;
                        self.changed("TUN IPv6 setting updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::DnsEnabled(enabled) if self.worker.is_none() => {
                let mut staged = self.proxies.clone();
                staged.dns.enabled = enabled;
                match staged.validate() {
                    Ok(()) => {
                        self.proxies = staged;
                        self.changed("Loopback DNS listener setting updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::DirectEcs(value) if self.worker.is_none() => self.direct_ecs = value,
            Message::ProxyEcs(value) if self.worker.is_none() => self.proxy_ecs = value,
            Message::ApplyEcs if self.worker.is_none() => {
                let mut settings = self.proxies.dns.clone();
                settings.direct_ecs = self.direct_ecs.trim().to_owned();
                settings.proxy_ecs = self.proxy_ecs.trim().to_owned();
                match settings.ecs() {
                    Ok(_) => {
                        self.direct_ecs = settings.direct_ecs.clone();
                        self.proxy_ecs = settings.proxy_ecs.clone();
                        self.proxies.dns = settings;
                        self.changed("DNS client subnets updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::DirectRules(value) if self.worker.is_none() => self.direct_rules = value,
            Message::ProxyRules(value) if self.worker.is_none() => self.proxy_rules = value,
            Message::ApplyRules if self.worker.is_none() && !self.downloading => {
                let mut policy = self.proxies.routing.clone();
                policy.direct = crate::routing::parse_selectors(&self.direct_rules);
                policy.proxy = crate::routing::parse_selectors(&self.proxy_rules);
                match policy.validate() {
                    Ok(()) => {
                        self.proxies.routing = policy;
                        self.changed("Routing categories updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::DefaultRoute(route) if self.worker.is_none() => {
                self.proxies.routing.default = route;
                self.changed("Default route updated.");
            }
            Message::Start if self.worker.is_none() && !self.quitting => {
                if self.downloading {
                    return Task::none();
                }
                if let Err(error) = self.proxies.validate() {
                    self.notice = error;
                    return Task::none();
                }
                self.changed("Connection configuration validated.");
                self.start_selected();
            }
            Message::ResetLearning
                if self.status == Status::Running && self.pending_switch.is_none() =>
            {
                if let Some(worker) = &self.worker {
                    self.notice = match worker.reset_learning() {
                        Ok(()) => "Learning reset requested.".into(),
                        Err(error) => error,
                    };
                }
            }
            Message::Stop => {
                self.pending_switch = None;
                self.stop();
            }
            Message::Opened(id) => {
                self.window = Some(id);
                #[cfg(windows)]
                if self.tray.is_none() {
                    match crate::tray::Tray::new() {
                        Ok(tray) => self.tray = Some(tray),
                        Err(_) => {
                            self.notice = "Tray unavailable. Closing the window will quit.".into();
                        }
                    }
                }
                if std::mem::take(&mut self.startup_pending) {
                    #[cfg(windows)]
                    let recovered = !self.recovery_failed;
                    #[cfg(not(windows))]
                    let recovered = true;
                    if self.proxies.start_proxy_on_login
                        && self.auto_save
                        && recovered
                        && self.proxies.selected.is_some()
                    {
                        self.start_selected();
                    }
                    #[cfg(windows)]
                    if self.proxies.start_minimized && self.has_tray() && recovered {
                        return window::set_mode(id, window::Mode::Hidden);
                    }
                }
            }
            Message::CloseRequested(id) => {
                self.window = Some(id);
                return if self.has_tray() {
                    window::set_mode(id, window::Mode::Hidden)
                } else {
                    self.quit()
                };
            }
            Message::Hide => {
                if self.has_tray()
                    && let Some(id) = self.window
                {
                    return window::set_mode(id, window::Mode::Hidden);
                }
            }
            Message::Quit => return self.quit(),
            #[cfg(windows)]
            Message::ProxySettings => {
                if std::process::Command::new("explorer.exe")
                    .arg("ms-settings:network-proxy")
                    .spawn()
                    .is_err()
                {
                    self.notice = "Unable to open Windows proxy settings.".into();
                }
            }
            Message::Tick => return self.tick(),
            _ => {}
        }
        Task::none()
    }

    fn has_tray(&self) -> bool {
        #[cfg(windows)]
        {
            self.tray.is_some()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    fn tick(&mut self) -> Task<Message> {
        while let Some(event) = self.worker.as_ref().and_then(Worker::poll) {
            match event {
                Event::Ready(flow) if self.status == Status::Starting => {
                    self.traffic.attach(flow);
                    self.status = Status::Running;
                    self.notice = if self.proxies.tun.enabled {
                        "System tunnel ready. Remote connectivity is not verified.".into()
                    } else {
                        "Local proxy ready. Remote connectivity is not verified.".into()
                    };
                }
                Event::Ready(_) => {}
                Event::Reconnecting(reason)
                    if matches!(self.status, Status::Running | Status::Reconnecting) =>
                {
                    self.traffic.detach();
                    self.status = Status::Reconnecting;
                    self.notice = reason;
                }
                Event::Reconnecting(_) => {}
                #[cfg(target_os = "linux")]
                Event::Blocked(reason) => {
                    if self.status != Status::Stopping {
                        self.traffic.detach();
                        self.status = Status::Blocked;
                        self.notice = format!(
                            "{reason} Disconnect to release the Kill Switch; inspect firewall if cleanup fails."
                        );
                    }
                }
                Event::Reconnected(flow)
                    if matches!(self.status, Status::Running | Status::Reconnecting) =>
                {
                    self.status = Status::Running;
                    self.traffic.attach(flow);
                    self.notice =
                        "Network or profile changed. Connections re-established on demand.".into();
                }
                Event::Reconnected(_) => {}
                Event::Switched(id, result) => {
                    if self.status == Status::Running && self.pending_switch == Some(id) {
                        self.pending_switch = None;
                        match result {
                            Ok(()) => {
                                self.proxies.selected = Some(id);
                                self.sync_draft();
                                self.changed(
                                    "Proxy switched. Existing connections must reconnect.",
                                );
                            }
                            Err(error) => self.notice = error,
                        }
                    }
                }
                Event::LearningReset(cleared) => {
                    if self.status == Status::Running {
                        self.notice = if cleared {
                            "Learning history cleared; existing connections retained.".into()
                        } else {
                            "Unable to reset learning history.".into()
                        };
                    }
                }
                Event::Finished(result) => {
                    self.traffic.detach();
                    self.worker = None;
                    self.status = Status::Idle;
                    self.pending_switch = None;
                    self.notice = result.err().unwrap_or_else(|| "Disconnected.".into());
                    if self.quitting {
                        return self.close_window();
                    }
                }
            }
        }

        self.traffic.sample();
        #[cfg(windows)]
        self.memory.sample();

        #[cfg(windows)]
        if let Some(action) = self.tray.as_ref().and_then(crate::tray::Tray::poll) {
            match action {
                crate::tray::Action::Show if !self.quitting => {
                    if let Some(id) = self.window {
                        return window::set_mode(id, window::Mode::Windowed);
                    }
                }
                crate::tray::Action::Show => {}
                crate::tray::Action::Quit => return self.quit(),
            }
        }

        Task::none()
    }

    fn stop(&mut self) {
        if let Some(worker) = &mut self.worker {
            worker.stop();
            self.status = Status::Stopping;
        }
    }

    fn quit(&mut self) -> Task<Message> {
        self.quitting = true;
        self.pending_switch = None;
        if self.worker.is_some() {
            self.stop();
            Task::none()
        } else {
            self.close_window()
        }
    }

    fn close_window(&self) -> Task<Message> {
        self.window.map(window::close).unwrap_or_else(iced::exit)
    }

    pub fn view(&self) -> Element<'_, Message> {
        let editable = self.worker.is_none() && !self.quitting;
        let editable = editable && !self.downloading;
        let status = match self.status {
            Status::Idle => "Disconnected",
            Status::Starting => "Connecting",
            Status::Reconnecting => "Reconnecting",
            #[cfg(target_os = "linux")]
            Status::Blocked => "Connection failed (Kill Switch retained)",
            Status::Running if self.proxies.tun.enabled => "System tunnel active",
            Status::Running => "Local proxy active",
            Status::Stopping => "Disconnecting",
        };

        let mut name = text_input("Proxy name", &self.name);
        let mut address = text_input("example.org:8388", &self.profile.address);
        let mut password = text_input("Password or key", &self.profile.password.0).secure(true);
        let mut socks = text_input("1080", &self.proxies.socks_port);
        let mut http = text_input("1081", &self.proxies.http_port);
        let mut share = text_input("ss://...", &self.share_url.0).secure(true);
        if editable {
            name = name.on_input(Message::Name);
            address = address.on_input(Message::Address);
            password = password.on_input(|value| Message::Password(Secret(value)));
            socks = socks.on_input(Message::SocksPort);
            http = http.on_input(Message::HttpPort);
            share = share.on_input(|value| Message::ShareUrl(Secret(value)));
        }

        let mut start = button("Connect");
        if editable && self.proxies.selected.is_some() {
            start = start.on_press(Message::Start);
        }
        let mut stop = button("Disconnect");
        if self.worker.is_some() && self.status != Status::Stopping {
            stop = stop.on_press(Message::Stop);
        }
        let mut import = button("Import");
        if editable {
            import = import.on_press(Message::Import);
        }
        let mut hide = button("Hide to tray");
        if self.has_tray() && !self.quitting {
            hide = hide.on_press(Message::Hide);
        }

        let method: Element<'_, Message> = if editable {
            pick_list(METHODS, Some(self.profile.method), Message::Method).into()
        } else {
            text(self.profile.method).into()
        };

        let profile_actions = row![
            button("Save configuration").on_press_maybe(editable.then_some(Message::SaveProfile)),
            button("Load configuration").on_press_maybe(editable.then_some(Message::LoadProfile)),
            button("Delete saved configuration")
                .on_press_maybe(editable.then_some(Message::DeleteProfile)),
        ]
        .spacing(8);

        let selectable =
            editable || (self.status == Status::Running && self.pending_switch.is_none());
        let mut proxy_rows = column![].spacing(6);
        for proxy in &self.proxies.proxies {
            let selected = Some(proxy.id) == self.proxies.selected;
            let label = if selected { "Selected" } else { "Select" };
            proxy_rows = proxy_rows.push(
                row![
                    button(label).on_press_maybe(
                        (selectable && !selected).then_some(Message::SelectProxy(proxy.id))
                    ),
                    column![text(&proxy.name), text(&proxy.profile.address).size(13)].width(Fill),
                    text(proxy.profile.method).size(12),
                    text(self.latency.get(&proxy.id).map_or("—", String::as_str)).size(12),
                    button("Tunnel test").on_press_maybe(
                        (self.latency.get(&proxy.id).map(String::as_str) != Some("Testing"))
                            .then_some(Message::TestProxy(proxy.id))
                    ),
                ]
                .spacing(8),
            );
        }
        let has_selected = editable && self.proxies.selected.is_some();

        let routing_controls = column![
            text("Routing and subscriptions").size(22),
            row![
                button(if self.proxies.routing.enabled {
                    "Disable routing"
                } else {
                    "Enable routing"
                })
                .on_press_maybe(
                    editable.then_some(Message::RoutingEnabled(!self.proxies.routing.enabled))
                ),
                button("Update routing databases")
                    .on_press_maybe(editable.then_some(Message::UpdateRules)),
            ]
            .spacing(8),
            pick_list(
                [
                    crate::routing::DefaultRoute::Proxy,
                    crate::routing::DefaultRoute::Direct,
                ],
                Some(self.proxies.routing.default),
                Message::DefaultRoute,
            ),
            button(if self.proxies.routing.direct_geoip {
                "Direct domain GeoIP: on (CN)"
            } else {
                "Direct domain GeoIP: off"
            })
            .on_press_maybe(
                editable.then_some(Message::DirectGeoip(!self.proxies.routing.direct_geoip))
            ),
            text("Direct DNS first; CN IP direct, other public IP proxy.").size(13),
            text("Direct GeoSite categories"),
            text_input("geosite:cn", &self.direct_rules)
                .on_input_maybe(editable.then_some(Message::DirectRules)),
            text("Proxy GeoSite categories"),
            text_input("geosite:geolocation-!cn", &self.proxy_rules)
                .on_input_maybe(editable.then_some(Message::ProxyRules)),
            button("Apply categories").on_press_maybe(editable.then_some(Message::ApplyRules)),
            row![
                text_input("HTTPS subscription URL", &self.subscription_url.0)
                    .secure(true)
                    .on_input(|value| Message::SubscriptionUrl(Secret(value))),
                button("Import subscription")
                    .on_press_maybe(editable.then_some(Message::FetchSubscription)),
                button("Refresh selected").on_press_maybe(
                    (editable
                        && self
                            .proxies
                            .active()
                            .is_some_and(|p| p.subscription.is_some()))
                    .then_some(Message::RefreshSubscription)
                ),
            ]
            .spacing(8),
            text(if self.downloading {
                "Downloading..."
            } else {
                "Apply categories before starting the proxy."
            })
            .size(13),
        ]
        .spacing(8);

        #[cfg(windows)]
        let system_proxy = button(if self.proxies.system_proxy {
            "Disable automatic system proxy"
        } else {
            "Enable automatic system proxy"
        })
        .on_press_maybe(editable.then_some(Message::SystemProxy(!self.proxies.system_proxy)));
        #[cfg(not(windows))]
        let system_proxy =
            text("Optional loopback proxies can be configured in individual applications.")
                .size(14);

        #[cfg(windows)]
        let startup_controls = column![
            text("Startup").size(22),
            button(if self.login_registered {
                "Disable launch on login"
            } else {
                "Launch on login"
            })
            .on_press_maybe(editable.then_some(Message::StartOnLogin(!self.login_registered))),
            button(if self.proxies.start_minimized {
                "Show window on login"
            } else {
                "Hide to tray on login"
            })
            .on_press_maybe(
                editable.then_some(Message::StartMinimized(!self.proxies.start_minimized))
            ),
            button(if self.proxies.start_proxy_on_login {
                "Do not connect on login"
            } else {
                "Connect on login"
            })
            .on_press_maybe(editable.then_some(Message::StartProxyOnLogin(
                !self.proxies.start_proxy_on_login
            ))),
        ]
        .spacing(8);
        #[cfg(not(windows))]
        let startup_controls = column![
            button(if self.proxies.start_proxy_on_login {
                "Do not connect with --startup"
            } else {
                "Connect with --startup"
            })
            .on_press_maybe(editable.then_some(Message::StartProxyOnLogin(
                !self.proxies.start_proxy_on_login
            ))),
            text("Use your desktop's startup launcher to run silvroute --startup.").size(13),
        ]
        .spacing(8);

        let tun_controls = column![
            text("System tunnel").size(22),
            text_input("Automatic egress (optional interface override)", &self.proxies.tun.outbound_interface)
                .on_input_maybe(editable.then_some(Message::TunOutboundInterface)),
            button(if self.proxies.tun.enabled {
                "Disable system tunnel"
            } else {
                "Enable system tunnel"
            })
            .on_press_maybe(editable.then_some(Message::TunEnabled(!self.proxies.tun.enabled))),
            button(if self.proxies.tun.automatic {
                "Use manual system routes"
            } else {
                "Use automatic routes and DNS"
            })
            .on_press_maybe(
                (editable && cfg!(any(windows, target_os = "linux", target_os = "macos")))
                    .then_some(Message::TunAutomatic(!self.proxies.tun.automatic)),
            ),
            button(if self.proxies.tun.ipv6 {
                "Disable IPv6"
            } else {
                "Enable IPv6"
            })
            .on_press_maybe(editable.then_some(Message::TunIpv6(!self.proxies.tun.ipv6))),
            text("Automatic mode generates virtual addresses for each connection. IPv6 requires MTU >= 1280 and physical IPv6 egress. Manual mode requires explicit addresses and routes in configuration.").size(13),
            text("Requires administrator/root privileges. Automatic mode supports Windows, Linux and macOS; Linux requires iproute2 and systemd-resolved. Windows requires a trusted wintun.dll beside the executable. Route capture alone is not a kill switch.").size(13),
        ]
        .spacing(8);

        #[cfg(target_os = "linux")]
        let tun_controls = tun_controls
            .push(
                button(if self.proxies.tun.kill_switch {
                    "Disable Kill Switch"
                } else {
                    "Enable Kill Switch"
                })
                .on_press_maybe(
                    (editable && self.proxies.tun.enabled && self.proxies.tun.automatic)
                        .then_some(Message::TunKillSwitch(!self.proxies.tun.kill_switch)),
                ),
            )
            .push(text("Linux nftables: blocks ordinary non-tunnel output during connection and recovery. A crash can leave the filter installed; see recovery instructions.").size(13));

        let dns_controls = column![
            text("Loopback DNS listener").size(22),
            button(if self.proxies.dns.enabled {
                "Disable loopback DNS"
            } else {
                "Enable loopback DNS"
            })
            .on_press_maybe(editable.then_some(Message::DnsEnabled(!self.proxies.dns.enabled))),
            text(format!("Loopback port: {}", self.proxies.dns.port)),
            text("TUN always intercepts captured TCP/UDP port 53 using the same DNS policy.").size(13),
            text("Direct DNS EDNS Client Subnet"),
            text_input("Default (no ECS override)", &self.direct_ecs)
                .on_input_maybe(editable.then_some(Message::DirectEcs)),
            text("Proxy DNS EDNS Client Subnet"),
            text_input("Default (no ECS override)", &self.proxy_ecs)
                .on_input_maybe(editable.then_some(Message::ProxyEcs)),
            button("Apply client subnets").on_press_maybe(editable.then_some(Message::ApplyEcs)),
            text("IPv4 or IPv6 CIDR. Each resolver receives only its configured subnet. Blank sends no ECS.")
                .size(13),
            text("Configure upstream DNS endpoints in config.toml. Only automatic TUN mode configures system DNS.")
                .size(13),
        ]
        .spacing(8);

        let diagnostics = column![
            text(
                self.worker
                    .as_ref()
                    .and_then(Worker::route_summary)
                    .unwrap_or_else(|| "Route diagnostics inactive".into())
            )
            .size(13),
            text(
                self.worker
                    .as_ref()
                    .and_then(Worker::learning_summary)
                    .unwrap_or_else(|| "Learner inactive".into())
            )
            .size(13),
            button("Reset learning history").on_press_maybe(
                (self.status == Status::Running
                    && self.pending_switch.is_none()
                    && self.proxies.routing.adaptive.enabled)
                    .then_some(Message::ResetLearning)
            ),
        ]
        .spacing(4);

        #[cfg(windows)]
        let diagnostics = diagnostics.push(text(self.memory.summary()).size(13));
        #[cfg(not(windows))]
        let diagnostics = diagnostics.push(
            text("Network changes are monitored; learned direct promotion remains disabled.")
                .size(13),
        );

        #[cfg(windows)]
        let platform_controls = column![
            button("Open Windows proxy settings").on_press(Message::ProxySettings),
            text("Automatic system proxy is opt-in. Original Windows LAN settings are restored when the local service stops.").size(14),
        ]
        .spacing(8);
        #[cfg(not(windows))]
        let platform_controls = text(
            "Automatic system proxy and tray integration are not implemented on this platform.",
        )
        .size(14);

        let content = column![
            text("Silvroute").size(32),
            text(status).size(20),
            text(self.traffic.summary()).size(14),
            row![start, stop, hide, button("Quit").on_press(Message::Quit)].spacing(8),
            tun_controls,
            diagnostics,
            text("Connection profiles").size(22),
            proxy_rows,
            row![
                button("Duplicate").on_press_maybe(has_selected.then_some(Message::DuplicateProxy)),
                button("Copy URL").on_press_maybe(has_selected.then_some(Message::Export)),
                button("Remove").on_press_maybe(has_selected.then_some(Message::RemoveProxy)),
                button("Up").on_press_maybe(has_selected.then_some(Message::MoveProxy(true))),
                button("Down").on_press_maybe(has_selected.then_some(Message::MoveProxy(false))),
            ]
            .spacing(8),
            row![share, import].spacing(8),
            text("Profile editor").size(22),
            name,
            text("Server address"),
            address,
            text("Password / AEAD-2022 key"),
            password,
            text("Encryption method"),
            method,
            row![
                button("New draft").on_press_maybe(editable.then_some(Message::NewDraft)),
                button("Add").on_press_maybe(editable.then_some(Message::AddProxy)),
                button("Apply edits").on_press_maybe(has_selected.then_some(Message::UpdateProxy)),
            ]
            .spacing(8),
            profile_actions,
            routing_controls,
            text("Optional loopback proxies").size(22),
            button(if self.proxies.local_proxy {
                "Disable HTTP/SOCKS5 listeners"
            } else {
                "Enable HTTP/SOCKS5 listeners"
            })
            .on_press_maybe(editable.then_some(Message::LocalProxy(!self.proxies.local_proxy))),
            text("The system tunnel does not need these ports.").size(13),
            row![
                column![text("SOCKS5 (TCP / UDP)"), socks].spacing(6),
                column![text("HTTP (TCP)"), http].spacing(6),
            ]
            .spacing(12),
            text("Use equal ports for mixed HTTP/SOCKS5. Listeners bind to 127.0.0.1 only."),
            text("Local proxy authentication (HTTP and SOCKS5)"),
            text_input("Username (optional)", &self.local_username)
                .on_input_maybe(editable.then_some(Message::LocalUsername)),
            text_input("Password (optional)", &self.local_password.0)
                .secure(true)
                .on_input_maybe(editable.then_some(|value| Message::LocalPassword(Secret(value)))),
            button("Apply local authentication")
                .on_press_maybe(editable.then_some(Message::ApplyLocalAuth)),
            text("Blank username and password disable authentication. SOCKS5 UDP uses a private relay port returned by UDP ASSOCIATE. Proxy clients must supply credentials themselves.").size(13),
            dns_controls,
            startup_controls,
            system_proxy,
            platform_controls,
            text(&self.notice).size(15),
            text("Apply edits before starting or switching. Save once to enable auto-save.").size(13),
            text("config.toml stores credentials in plain text. Keep it private.").size(13),
        ]
        .spacing(10)
        .padding(24);

        container(scrollable(content).width(Fill))
            .width(Fill)
            .height(Fill)
            .into()
    }
}
