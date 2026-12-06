#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

#[cfg(windows)]
mod adaptive;
mod app;
mod config;
mod inbound;
#[cfg(windows)]
mod dns;
#[cfg(windows)]
mod downloads;
#[cfg(windows)]
mod geoip;
#[cfg(windows)]
mod instance;
#[cfg(windows)]
mod memory;
#[cfg(windows)]
mod network;
mod probe;
mod proxy;
#[cfg(windows)]
mod resources;
#[cfg(windows)]
mod route_stats;
#[cfg(windows)]
mod routing;
mod service;
#[cfg(windows)]
mod startup;
#[cfg(windows)]
mod system_proxy;
mod traffic;

#[cfg(windows)]
mod tray;

#[cfg(windows)]
mod storage;

fn main() -> iced::Result {
    #[cfg(windows)]
    let Some(_instance) = instance::acquire() else {
        return Ok(());
    };

    iced::application(app::App::new, app::App::update, app::App::view)
        .title("SR Windows")
        .subscription(app::App::subscription)
        .window_size((760.0, 820.0))
        .exit_on_close_request(false)
        .centered()
        .run()
}
