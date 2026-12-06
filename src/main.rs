#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod adaptive;
mod app;
mod config;
mod dns;
mod dns_engine;
mod downloads;
mod generation;
mod geoip;
mod inbound;
#[cfg(windows)]
mod instance;
#[cfg(target_os = "linux")]
mod kill_switch;
#[cfg(windows)]
mod memory;
mod network;
mod observe;
mod outbound;
mod probe;
mod proxy;
mod resources;
mod route_policy;
mod route_stats;
mod routing;
mod routing_engine;
mod service;
#[cfg(windows)]
mod startup;
mod storage;
#[cfg(windows)]
mod system_proxy;
mod traffic;
#[cfg(windows)]
mod tray;
mod tun_ingress;
#[cfg(target_os = "macos")]
mod tun_macos;
#[cfg(target_os = "linux")]
mod tun_system;
#[cfg(windows)]
mod tun_windows;

fn main() -> iced::Result {
    #[cfg(windows)]
    let Some(_instance) = instance::acquire() else {
        return Ok(());
    };

    iced::application(app::App::new, app::App::update, app::App::view)
        .title("Silvroute")
        .subscription(app::App::subscription)
        .window_size((760.0, 820.0))
        .exit_on_close_request(false)
        .centered()
        .run()
}
