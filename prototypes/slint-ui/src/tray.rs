//! Tray icon with "Connect/Disconnect", "Open BYDLO", "Quit".
//! Windows and macOS: `tray-icon` (native APIs). Linux: `ksni` (StatusNotifierItem over D-Bus, no GTK).
//! Slint has no tray of its own; this module checks how much glue a tray needs (ADR-0002, item 3).

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use slint::{ComponentHandle, Timer, TimerMode};

use crate::{AppWindow, ConnState, Mock};

/// Pushes new labels into the native tray menu.
type Updater = Box<dyn Fn(Labels)>;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Labels {
    connected: bool,
    english: bool,
}

impl Labels {
    fn read(w: &AppWindow) -> Self {
        let m = w.global::<Mock>();
        Self {
            connected: m.get_state() == ConnState::Connected,
            english: m.get_language() == 1,
        }
    }
    fn toggle(self) -> &'static str {
        match (self.connected, self.english) {
            (true, true) => "Disconnect",
            (false, true) => "Connect",
            (true, false) => "Отключить",
            (false, false) => "Подключить",
        }
    }
    fn open(self) -> &'static str {
        if self.english {
            "Open BYDLO"
        } else {
            "Открыть BYDLO"
        }
    }
    fn quit(self) -> &'static str {
        if self.english { "Quit" } else { "Выйти" }
    }
}

#[derive(Clone, Copy)]
enum Action {
    Toggle,
    Open,
    Quit,
}

/// Runs a tray action on the UI thread. Callable from any thread.
fn dispatch(weak: slint::Weak<AppWindow>, action: Action) {
    let _ = slint::invoke_from_event_loop(move || {
        let Some(w) = weak.upgrade() else { return };
        match action {
            Action::Toggle => w.global::<Mock>().invoke_toggle_connection(),
            Action::Open => {
                let _ = w.show();
            }
            Action::Quit => {
                let _ = slint::quit_event_loop();
            }
        }
    });
}

fn logo_rgba(w: &AppWindow) -> Option<(Vec<u8>, u32, u32)> {
    let buffer = w.get_logo().to_rgba8()?;
    Some((buffer.as_bytes().to_vec(), buffer.width(), buffer.height()))
}

thread_local! {
    static KEEP_ALIVE: std::cell::RefCell<Vec<Box<dyn std::any::Any>>> = const { std::cell::RefCell::new(Vec::new()) };
    static SYNC: Timer = Timer::default();
}

/// Starts the tray once the event loop runs. The returned flag turns true when the tray exists.
pub fn start(window: &AppWindow) -> Rc<Cell<bool>> {
    let ready = Rc::new(Cell::new(false));
    let flag = ready.clone();
    let weak = window.as_weak();
    Timer::single_shot(Duration::ZERO, move || {
        let Some(w) = weak.upgrade() else { return };
        match platform::create(&w) {
            Ok(updater) => {
                flag.set(true);
                // Keep menu labels in sync with the connection state and the language.
                let last = Cell::new(Labels::read(&w));
                let weak = w.as_weak();
                SYNC.with(|t| {
                    t.start(TimerMode::Repeated, Duration::from_millis(300), move || {
                        let Some(w) = weak.upgrade() else { return };
                        let now = Labels::read(&w);
                        if now != last.get() {
                            last.set(now);
                            updater(now);
                        }
                    })
                });
            }
            Err(e) => eprintln!("tray unavailable: {e}"),
        }
    });
    ready
}

#[cfg(any(windows, target_os = "macos"))]
mod platform {
    use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{Icon, TrayIconBuilder};

    use super::{Action, KEEP_ALIVE, Labels, Updater, dispatch, logo_rgba};
    use crate::AppWindow;
    use slint::ComponentHandle;

    pub(super) fn create(w: &AppWindow) -> Result<Updater, Box<dyn std::error::Error>> {
        let labels = Labels::read(w);
        let toggle = MenuItem::new(labels.toggle(), true, None);
        let open = MenuItem::new(labels.open(), true, None);
        let quit = MenuItem::new(labels.quit(), true, None);
        let menu = Menu::new();
        menu.append_items(&[&toggle, &open, &PredefinedMenuItem::separator(), &quit])?;

        let (rgba, width, height) = logo_rgba(w).ok_or("logo is not decodable")?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("BYDLO")
            .with_icon(Icon::from_rgba(rgba, width, height)?)
            .build()?;

        let ids = (toggle.id().clone(), open.id().clone(), quit.id().clone());
        let weak = w.as_weak();
        MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |event: MenuEvent| {
            let action = if event.id == ids.0 {
                Action::Toggle
            } else if event.id == ids.1 {
                Action::Open
            } else if event.id == ids.2 {
                Action::Quit
            } else {
                return;
            };
            dispatch(weak.clone(), action);
        })));

        KEEP_ALIVE.with(|k| k.borrow_mut().push(Box::new(tray)));
        Ok(Box::new(move |labels: Labels| {
            toggle.set_text(labels.toggle());
            open.set_text(labels.open());
            quit.set_text(labels.quit());
        }))
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use ksni::blocking::TrayMethods;
    use ksni::menu::StandardItem;

    use super::{Action, KEEP_ALIVE, Labels, Updater, dispatch, logo_rgba};
    use crate::AppWindow;
    use slint::ComponentHandle;

    struct Sni {
        weak: slint::Weak<AppWindow>,
        labels: Labels,
        icon: ksni::Icon,
    }

    impl Sni {
        fn item(&self, label: &str, action: Action) -> ksni::MenuItem<Self> {
            StandardItem {
                label: label.into(),
                activate: Box::new(move |tray: &mut Self| dispatch(tray.weak.clone(), action)),
                ..Default::default()
            }
            .into()
        }
    }

    impl ksni::Tray for Sni {
        fn id(&self) -> String {
            "bydlo-prototype".into()
        }
        fn title(&self) -> String {
            "BYDLO".into()
        }
        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            vec![self.icon.clone()]
        }
        fn activate(&mut self, _x: i32, _y: i32) {
            dispatch(self.weak.clone(), Action::Open);
        }
        fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
            vec![
                self.item(self.labels.toggle(), Action::Toggle),
                self.item(self.labels.open(), Action::Open),
                ksni::MenuItem::Separator,
                self.item(self.labels.quit(), Action::Quit),
            ]
        }
    }

    pub(super) fn create(w: &AppWindow) -> Result<Updater, Box<dyn std::error::Error>> {
        let (rgba, width, height) = logo_rgba(w).ok_or("logo is not decodable")?;
        // SNI wants ARGB32 in network byte order.
        let (pixels, _) = rgba.as_chunks::<4>();
        let argb = pixels
            .iter()
            .flat_map(|&[r, g, b, a]| [a, r, g, b])
            .collect();
        let tray = Sni {
            weak: w.as_weak(),
            labels: Labels::read(w),
            icon: ksni::Icon {
                width: width as i32,
                height: height as i32,
                data: argb,
            },
        };
        let handle = std::rc::Rc::new(tray.spawn()?);
        KEEP_ALIVE.with(|k| k.borrow_mut().push(Box::new(handle.clone())));
        Ok(Box::new(move |labels: Labels| {
            handle.update(|t| t.labels = labels);
        }))
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
mod platform {
    use super::{Labels, Updater};
    use crate::AppWindow;

    pub(super) fn create(_: &AppWindow) -> Result<Updater, Box<dyn std::error::Error>> {
        Err("no tray on this platform".into())
    }
}
