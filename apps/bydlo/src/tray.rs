//! Native menu events are consumed on the Slint thread.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct MenuState {
    pub english: bool,
    pub active: bool,
    pub enabled: bool,
}
impl MenuState {
    fn labels(self) -> [&'static str; 3] {
        match (self.english, self.active) {
            (true, true) => ["Open", "Disconnect", "Quit"],
            (true, false) => ["Open", "Connect", "Quit"],
            (false, true) => ["Открыть", "Отключить", "Выйти"],
            (false, false) => ["Открыть", "Подключить", "Выйти"],
        }
    }
}
#[derive(Clone, Copy)]
pub(super) enum Action {
    Open,
    Toggle,
    Quit,
}
fn rgba() -> Option<Vec<u8>> {
    let mut reader = png::Decoder::new(std::io::Cursor::new(include_bytes!(
        "../../../ui/assets/bydlo-256.png"
    )))
    .read_info()
    .ok()?;
    let mut pixels = vec![0; reader.output_buffer_size()?];
    let frame = reader.next_frame(&mut pixels).ok()?;
    (frame.width == 256 && frame.height == 256 && pixels.len() == 256 * 256 * 4).then_some(pixels)
}

#[cfg(any(windows, target_os = "macos"))]
pub(super) fn create(mut state: MenuState) -> Option<impl FnMut(MenuState) -> Option<Action>> {
    use tray_icon::{
        Icon, TrayIconBuilder,
        menu::{Menu, MenuEvent, MenuItem},
    };
    let menu = Menu::new();
    let items = state.labels().map(|label| MenuItem::new(label, true, None));
    items[1].set_enabled(state.enabled);
    for item in &items {
        menu.append(item).ok()?;
    }
    let icon = TrayIconBuilder::new()
        .with_tooltip("BYDLO")
        .with_icon(Icon::from_rgba(rgba()?, 256, 256).ok()?)
        .with_menu(Box::new(menu))
        .build()
        .ok()?;
    Some(move |next: MenuState| {
        let _keep_alive = &icon;
        if state != next {
            state = next;
            for (item, label) in items.iter().zip(state.labels()) {
                item.set_text(label);
            }
            items[1].set_enabled(state.enabled);
        }
        let event = MenuEvent::receiver().try_recv().ok()?;
        items
            .iter()
            .position(|item| item.id() == &event.id)
            .map(|i| [Action::Open, Action::Toggle, Action::Quit][i])
    })
}

#[cfg(target_os = "linux")]
pub(super) use linux::create;
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use ksni::blocking::TrayMethods;
    use std::sync::mpsc;
    struct Tray {
        state: MenuState,
        tx: mpsc::Sender<Action>,
        pixels: Vec<u8>,
    }
    impl ksni::Tray for Tray {
        fn id(&self) -> String {
            "org.bydlo.desktop".into()
        }
        fn title(&self) -> String {
            "BYDLO".into()
        }
        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            vec![ksni::Icon {
                width: 256,
                height: 256,
                data: self.pixels.clone(),
            }]
        }
        fn activate(&mut self, _: i32, _: i32) {
            let _ = self.tx.send(Action::Open);
        }
        fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
            self.state
                .labels()
                .into_iter()
                .enumerate()
                .map(|(i, label)| {
                    ksni::menu::StandardItem {
                        label: label.into(),
                        enabled: i != 1 || self.state.enabled,
                        activate: Box::new(move |tray: &mut Self| {
                            let _ = tray
                                .tx
                                .send([Action::Open, Action::Toggle, Action::Quit][i]);
                        }),
                        ..Default::default()
                    }
                    .into()
                })
                .collect()
        }
    }
    pub(crate) fn create(mut state: MenuState) -> Option<impl FnMut(MenuState) -> Option<Action>> {
        let (tx, rx) = mpsc::channel();
        let mut pixels = rgba()?;
        for pixel in pixels.as_chunks_mut::<4>().0 {
            pixel.rotate_right(1);
        }
        let handle = Tray { state, tx, pixels }.spawn().ok()?;
        Some(move |next| {
            if state != next {
                state = next;
                handle.update(|tray| tray.state = next)?;
            }
            rx.try_recv().ok()
        })
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn tray_asset_and_labels() {
        assert!(super::rgba().is_some());
        let mut state = super::MenuState {
            english: false,
            active: false,
            enabled: true,
        };
        assert_eq!(state.labels()[1], "Подключить");
        state.english = true;
        state.active = true;
        assert_eq!(state.labels()[1], "Disconnect");
    }
}
