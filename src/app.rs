//! Iced state and messages. Network work never runs on the GUI thread.

use std::time::Duration;

use iced::widget::{button, column, container, pick_list, row, scrollable, text, text_input};
use iced::{Element, Fill, Subscription, Task, window};

use crate::config::{METHODS, Profile, Secret};
use crate::service::{Event, Worker};

#[derive(Debug, Clone)]
pub enum Message {
    Address(String),
    Password(Secret),
    Method(&'static str),
    SocksPort(String),
    HttpPort(String),
    ShareUrl(Secret),
    Import,
    Start,
    Stop,
    Tick,
    Opened(window::Id),
    CloseRequested(window::Id),
    Hide,
    Quit,
    ProxySettings,
    #[cfg(windows)]
    SaveProfile,
    #[cfg(windows)]
    LoadProfile,
    #[cfg(windows)]
    DeleteProfile,
}

#[derive(Default, PartialEq, Eq)]
enum Status {
    #[default]
    Idle,
    Starting,
    Running,
    Stopping,
}

#[derive(Default)]
pub struct App {
    profile: Profile,
    share_url: Secret,
    worker: Option<Worker>,
    status: Status,
    notice: String,
    window: Option<window::Id>,
    quitting: bool,
    #[cfg(windows)]
    tray: Option<crate::tray::Tray>,
}

impl App {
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
            Message::Address(value) if self.worker.is_none() => self.profile.address = value,
            Message::Password(value) if self.worker.is_none() => self.profile.password = value,
            Message::Method(value) if self.worker.is_none() => self.profile.method = value,
            Message::SocksPort(value) if self.worker.is_none() => self.profile.socks_port = value,
            Message::HttpPort(value) if self.worker.is_none() => self.profile.http_port = value,
            Message::ShareUrl(value) if self.worker.is_none() => self.share_url = value,
            Message::Import if self.worker.is_none() => {
                self.notice = match self.profile.import_url(&self.share_url.0) {
                    Ok(()) => {
                        self.share_url.0.clear();
                        "Profile imported.".into()
                    }
                    Err(error) => error,
                };
            }
            #[cfg(windows)]
            Message::SaveProfile if self.worker.is_none() => {
                self.notice = crate::storage::save(&self.profile)
                    .map(|()| "Profile saved with Windows DPAPI protection.".into())
                    .unwrap_or_else(|error| error);
            }
            #[cfg(windows)]
            Message::LoadProfile if self.worker.is_none() => {
                self.notice = match crate::storage::load() {
                    Ok(profile) => {
                        self.profile = profile;
                        "Saved profile loaded.".into()
                    }
                    Err(error) => error,
                };
            }
            #[cfg(windows)]
            Message::DeleteProfile if self.worker.is_none() => {
                self.notice = crate::storage::delete()
                    .map(|()| "Saved profile deleted.".into())
                    .unwrap_or_else(|error| error);
            }
            Message::Start if self.worker.is_none() && !self.quitting => {
                match self.profile.build().and_then(Worker::start) {
                    Ok(worker) => {
                        self.worker = Some(worker);
                        self.status = Status::Starting;
                        self.notice.clear();
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::Stop => self.stop(),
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
                if self.has_tray() {
                    if let Some(id) = self.window {
                        return window::set_mode(id, window::Mode::Hidden);
                    }
                }
            }
            Message::Quit => return self.quit(),
            Message::ProxySettings => {
                #[cfg(windows)]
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
                Event::Ready if self.status == Status::Starting => {
                    self.status = Status::Running;
                    self.notice =
                        "Local listeners are ready. Remote connectivity is not verified.".into();
                }
                Event::Ready => {}
                Event::Finished(result) => {
                    self.worker = None;
                    self.status = Status::Idle;
                    self.notice = result
                        .err()
                        .unwrap_or_else(|| "Local proxy stopped.".into());
                    if self.quitting {
                        return self.close_window();
                    }
                }
            }
        }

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
        let status = match self.status {
            Status::Idle => "Stopped",
            Status::Starting => "Starting",
            Status::Running => "Local proxy running",
            Status::Stopping => "Stopping",
        };

        let mut address = text_input("example.org:8388", &self.profile.address);
        let mut password = text_input("Password or key", &self.profile.password.0).secure(true);
        let mut socks = text_input("1080", &self.profile.socks_port);
        let mut http = text_input("1081", &self.profile.http_port);
        let mut share = text_input("ss://...", &self.share_url.0).secure(true);
        if editable {
            address = address.on_input(Message::Address);
            password = password.on_input(|value| Message::Password(Secret(value)));
            socks = socks.on_input(Message::SocksPort);
            http = http.on_input(Message::HttpPort);
            share = share.on_input(|value| Message::ShareUrl(Secret(value)));
        }

        let mut start = button("Start proxy");
        if editable {
            start = start.on_press(Message::Start);
        }
        let mut stop = button("Stop proxy");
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

        #[cfg(windows)]
        let profile_actions = row![
            button("Save profile").on_press_maybe(editable.then_some(Message::SaveProfile)),
            button("Load profile").on_press_maybe(editable.then_some(Message::LoadProfile)),
            button("Delete saved profile")
                .on_press_maybe(editable.then_some(Message::DeleteProfile)),
        ]
        .spacing(8);
        #[cfg(not(windows))]
        let profile_actions = row![];

        let content = column![
            text("SR Windows").size(32),
            text(status).size(20),
            row![start, stop, hide, button("Quit").on_press(Message::Quit)].spacing(8),
            text("Server profile").size(22),
            row![share, import].spacing(8),
            text("Server address"),
            address,
            text("Password / AEAD-2022 key"),
            password,
            text("Encryption method"),
            method,
            profile_actions,
            text("Local listeners").size(22),
            row![
                column![text("SOCKS5 (TCP / UDP)"), socks].spacing(6),
                column![text("HTTP (TCP)"), http].spacing(6),
            ]
            .spacing(12),
            text("Listeners bind to 127.0.0.1 only."),
            button("Open Windows proxy settings").on_press(Message::ProxySettings),
            text("To use the system proxy, manually configure the HTTP listener in Windows. Disable or restore it before stopping the proxy.").size(14),
            text(&self.notice).size(15),
            text("Saving is optional. Saved profiles are protected by Windows DPAPI.").size(13),
        ]
        .spacing(10)
        .padding(24);

        container(scrollable(content).width(Fill))
            .width(Fill)
            .height(Fill)
            .into()
    }
}
