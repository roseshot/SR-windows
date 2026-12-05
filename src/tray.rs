//! Keep tray objects on the GUI thread, where Windows dispatches their messages.

use tray_icon::{
    Icon, TrayIcon, TrayIconBuilder,
    menu::{Menu, MenuEvent, MenuItem},
};

pub enum Action {
    Show,
    Quit,
}

pub struct Tray {
    _icon: TrayIcon,
    show: MenuItem,
    quit: MenuItem,
}

impl Tray {
    pub fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let menu = Menu::new();
        let show = MenuItem::new("Show SR Windows", true, None);
        let quit = MenuItem::new("Quit", true, None);
        menu.append_items(&[&show, &quit])?;

        // A generated icon keeps the initial release independent of external image assets.
        let mut rgba = Vec::with_capacity(32 * 32 * 4);
        for y in 0_i32..32 {
            for x in 0_i32..32 {
                let inside = (x - 16).pow(2) + (y - 16).pow(2) <= 14_i32.pow(2);
                let mark = (x - 16).abs() <= 2 || (y - 16).abs() <= 2;
                rgba.extend_from_slice(if inside && mark {
                    &[255, 255, 255, 255]
                } else if inside {
                    &[38, 112, 204, 255]
                } else {
                    &[0, 0, 0, 0]
                });
            }
        }

        let icon = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("SR Windows")
            .with_icon(Icon::from_rgba(rgba, 32, 32)?)
            .build()?;

        Ok(Self {
            _icon: icon,
            show,
            quit,
        })
    }

    pub fn poll(&self) -> Option<Action> {
        while let Ok(event) = MenuEvent::receiver().try_recv() {
            if &event.id == self.show.id() {
                return Some(Action::Show);
            }
            if &event.id == self.quit.id() {
                return Some(Action::Quit);
            }
        }
        None
    }
}
