use crate::tray::{self, Action, MenuState};
use bydlo_runtime::{
    components::{Component, Engine},
    desktop::{self, Preferences, Profiles, Session},
    engines::{Error, State},
    network::Client,
    safety::{EngineMode, SafetyPolicy},
    storage::Store,
    tg_ws::TgWsProxy,
};
use slint::{CloseRequestResponse, ComponentHandle};
use std::{
    cell::RefCell,
    collections::VecDeque,
    io::Read,
    rc::Rc,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{runtime::Runtime, sync::oneshot};

// Only the bindings produced by slint-build use these patterns.
#[allow(
    unreachable_pub,
    missing_debug_implementations,
    clippy::unwrap_used,
    clippy::todo
)]
mod generated {
    slint::include_modules!();
}
use generated::{Desktop, ProfileRow};

impl Desktop {
    fn prefs(&self) -> Preferences {
        Preferences {
            english: self.get_en(),
            theme: self.get_theme(),
            accent: self.get_accent(),
            tinted: self.get_tinted(),
            tray: self.get_minimize(),
            retry: self.get_retry(),
            bypass: self.get_except_ru(),
            system_proxy: self.get_system_proxy(),
        }
    }
    fn configure(&self, p: &Preferences) {
        self.set_en(p.english);
        self.set_theme(p.theme);
        self.set_accent(p.accent);
        self.set_tinted(p.tinted);
        self.set_minimize(p.tray);
        self.set_retry(p.retry);
        self.set_except_ru(p.bypass);
        self.set_system_proxy(p.system_proxy);
    }
    fn menu(&self) -> MenuState {
        MenuState {
            english: self.get_en(),
            active: self.get_phase() != 0,
            enabled: self.get_can_toggle(),
        }
    }
    fn add(&self, profiles: &mut Profiles, data: desktop::Subscription) {
        let skipped = !data.skipped.is_empty();
        let Some(index) = profiles.append(data) else {
            self.set_failure(13);
            return;
        };
        let rows = profiles
            .labels()
            .map(|(name, protocol)| ProfileRow {
                name: name.into(),
                protocol: protocol.into(),
            })
            .collect::<Vec<_>>();
        self.set_profiles(Rc::new(slint::VecModel::from(rows)).into());
        self.set_selected(index as i32);
        self.set_failure(if skipped { 4 } else { 0 });
    }
}
const LIMIT: usize = 8 * 1024 * 1024;
fn import(source: i32) -> Result<Option<desktop::Subscription>, i32> {
    if source == 0 {
        let text = arboard::Clipboard::new()
            .and_then(|mut c| c.get_text())
            .map_err(|_| 2)?;
        if text.len() > LIMIT {
            return Err(1);
        }
        return desktop::parse_subscription(&text).map(Some).map_err(|_| 1);
    }
    let file = rfd::FileDialog::new();
    let file = if source == 2 {
        file.add_filter("QR", &["png", "jpg", "jpeg"])
    } else {
        file
    };
    let Some(path) = file.pick_file() else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(LIMIT as u64 + 1).read_to_end(&mut bytes))
        .map_err(|_| 2)?;
    if bytes.len() > LIMIT {
        return Err(2);
    }
    if source == 2 {
        desktop::parse_qr_image(&bytes).map(Some).map_err(|_| 3)
    } else {
        desktop::parse_subscription(std::str::from_utf8(&bytes).map_err(|_| 1)?)
            .map(Some)
            .map_err(|_| 1)
    }
}

#[derive(Default, Clone)]
struct Journal(Arc<Mutex<History>>);

#[derive(Default)]
struct History {
    hosts: VecDeque<String>,
    changed: bool,
}
impl Journal {
    fn push(&self, host: &str) {
        if let Ok(mut log) = self.0.lock() {
            if log.hosts.len() == 32 {
                log.hosts.pop_front();
            }
            log.hosts.push_back(host.to_owned());
            log.changed = true;
        }
    }
    fn take_update(&self) -> Option<String> {
        let mut log = self.0.lock().ok()?;
        if !std::mem::take(&mut log.changed) {
            return None;
        }
        Some(
            log.hosts
                .iter()
                .rev()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join("\n"),
        )
    }
}
fn components(ui: &Desktop, policy: SafetyPolicy, store: &Store, journal: Journal) {
    let data = store.directory().to_owned();
    for kind in [Engine::SingBox, Engine::Xray] {
        let installed = Component::current(kind)
            .and_then(|c| c.resolve(&data, None))
            .is_ok();
        if kind == Engine::Xray {
            ui.set_installed_xr(installed);
        } else {
            ui.set_installed_sb(installed);
        }
    }
    let weak = ui.as_weak();
    ui.on_download(move |xray| {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_downloading() || ui.get_phase() != 0 || ui.get_safe() || ui.get_mock() {
            return;
        }
        ui.set_downloading(true);
        ui.set_failure(0);
        let data = data.clone();
        let weak = weak.clone();
        let journal = journal.clone();
        tokio::task::spawn_blocking(move || {
            let kind = if xray { Engine::Xray } else { Engine::SingBox };
            let ok = if let (Ok(c), Ok(mut client)) =
                (Component::current(kind), Client::online(policy))
            {
                let result = c.download(&data, &mut client, &Default::default());
                for request in client.journal() {
                    journal.push(&request.host);
                }
                result.is_ok()
            } else {
                false
            };
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_downloading(false);
                if !ok {
                    ui.set_failure(8);
                } else if xray {
                    ui.set_installed_xr(true);
                } else {
                    ui.set_installed_sb(true);
                }
            });
        });
    });
}

struct Telegram {
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
    copy: Box<dyn Fn() -> bool>,
}
fn tools(ui: &Desktop, policy: SafetyPolicy, journal: Journal) -> Rc<RefCell<Option<Telegram>>> {
    let tool = Rc::new(RefCell::new(None::<Telegram>));
    let state = tool.clone();
    let weak = ui.as_weak();
    ui.on_copy_link(move || {
        if let Some(ui) = weak.upgrade() {
            ui.set_failure(if state.borrow().as_ref().is_some_and(|t| (t.copy)()) {
                11
            } else {
                2
            });
        }
    });
    let state = tool.clone();
    let weak = ui.as_weak();
    ui.on_telegram(move || {
        let Some(ui) = weak.upgrade() else { return };
        ui.set_failure(0);
        if ui.get_mock() {
            ui.set_tg(!ui.get_tg());
            return;
        }
        if let Some(t) = state.borrow_mut().take() {
            let _ = t.stop.send(());
            let _ = tokio::runtime::Handle::current().block_on(t.task);
            ui.set_tg(false);
            return;
        }
        let Ok((proxy, link)) = tokio::runtime::Handle::current().block_on(async {
            let proxy = TgWsProxy::bind(&policy, 0, TgWsProxy::generate_secret()?).await?;
            let link = proxy.link()?;
            Ok::<_, bydlo_runtime::tg_ws::Error>((proxy, link))
        }) else {
            ui.set_failure(10);
            return;
        };
        let (stop, rx) = oneshot::channel();
        let journal = journal.clone();
        let task = tokio::spawn(async move {
            let _ = proxy
                .serve(
                    async {
                        let _ = rx.await;
                    },
                    move |host| journal.push(host),
                    |_| {},
                )
                .await;
        });
        *state.borrow_mut() = Some(Telegram {
            stop,
            task,
            copy: Box::new(move || {
                arboard::Clipboard::new()
                    .and_then(|mut c| c.set_text(link.expose().to_string()))
                    .is_ok()
            }),
        });
        ui.set_tg(true);
    });
    tool
}

#[derive(Default)]
struct Vpn {
    profiles: Profiles,
    session: Option<Session>,
}
impl Vpn {
    fn toggle(&mut self, ui: &Desktop, policy: SafetyPolicy, store: &Store) {
        if !ui.get_can_toggle() {
            return;
        }
        if let Some(session) = self.session.as_mut() {
            session.stop();
            ui.set_phase(3);
            return;
        }
        ui.set_failure(0);
        if ui.get_safe() && !ui.get_mock() {
            ui.set_failure(6);
            return;
        }
        self.session = self
            .profiles
            .connect(ui.get_selected() as usize, policy, ui.prefs(), store);
        if self.session.is_some() {
            ui.set_phase(1);
        }
    }
    fn poll(&mut self, ui: &Desktop) {
        let Some(session) = self.session.as_mut() else {
            return;
        };
        if session.task.is_finished() {
            let result = tokio::runtime::Handle::current().block_on(&mut session.task);
            self.session = None;
            ui.set_phase(0);
            ui.set_failure(match result {
                Ok(Ok(())) => 0,
                Ok(Err(Error::Missing(_))) => 5,
                Ok(Err(Error::Safety(_))) => 6,
                Ok(Err(Error::Proxy)) => 12,
                _ => 7,
            });
        } else {
            ui.set_phase(match session.state() {
                State::Running => 2,
                State::Stopping => 3,
                _ => 1,
            });
        }
    }
}
pub(super) fn run(policy: SafetyPolicy) -> Result<(), Box<dyn std::error::Error>> {
    let runtime = Runtime::new()?;
    let _guard = runtime.enter();
    let store = Rc::new(Store::local()?);
    let ui = Desktop::new()?;
    ui.set_mock(policy.engine_mode() == EngineMode::Mock);
    ui.set_safe(policy.is_safe_dev());
    ui.set_windows(cfg!(windows));
    let mut prefs = Preferences::load(&store).ok();
    if let Some(p) = &prefs {
        ui.configure(p);
    } else {
        ui.set_failure(9);
    }
    let vpn = Rc::new(RefCell::new(Vpn::default()));
    if ui.get_mock() {
        ui.add(
            &mut vpn.borrow_mut().profiles,
            desktop::parse_subscription(
                "socks://example.org:1080#Helsinki\nsocks://example.net:1080#Tokyo",
            )?,
        );
    }
    let journal = Journal::default();
    components(&ui, policy, &store, journal.clone());
    let tg = tools(&ui, policy, journal.clone());
    let weak = ui.as_weak();
    let state = vpn.clone();
    ui.on_import_source(move |source| {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_phase() != 0 {
            return;
        }
        match import(source) {
            Ok(Some(data)) => ui.add(&mut state.borrow_mut().profiles, data),
            Ok(None) => (),
            Err(code) => ui.set_failure(code),
        }
    });
    let weak = ui.as_weak();
    let state = vpn.clone();
    let data = store.clone();
    ui.on_toggle(move || {
        if let Some(ui) = weak.upgrade() {
            state.borrow_mut().toggle(&ui, policy, &data);
        }
    });
    ui.on_quit(|| {
        let _ = slint::quit_event_loop();
    });
    let weak = ui.as_weak();
    ui.window().on_close_requested(move || {
        if let Some(ui) = weak.upgrade()
            && !(ui.get_minimize() && ui.get_has_tray())
        {
            ui.invoke_quit();
        }
        CloseRequestResponse::HideWindow
    });
    ui.show()?;
    let mut tray = tray::create(ui.menu());
    ui.set_has_tray(tray.is_some());
    let weak = ui.as_weak();
    let state = vpn.clone();
    let data = store.clone();
    let telegram = tg.clone();
    let timer = slint::Timer::default();
    let writable = prefs.is_some();
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(100),
        move || {
            let Some(ui) = weak.upgrade() else { return };
            state.borrow_mut().poll(&ui);
            if telegram
                .borrow()
                .as_ref()
                .is_some_and(|t| t.task.is_finished())
            {
                telegram.borrow_mut().take();
                ui.set_tg(false);
                ui.set_failure(10);
            }
            if let Some(event) = tray.as_mut().and_then(|poll| poll(ui.menu())) {
                match event {
                    Action::Open => {
                        let _ = ui.show();
                        ui.window().set_minimized(false);
                    }
                    Action::Toggle => ui.invoke_toggle(),
                    Action::Quit => ui.invoke_quit(),
                }
            }
            let current = ui.prefs();
            if writable && prefs.as_ref() != Some(&current) {
                if current.save(&data).is_err() {
                    ui.set_failure(9);
                }
                prefs = Some(current);
            }
            if let Some(text) = journal.take_update() {
                ui.set_journal(text.into());
            }
        },
    );
    let result = slint::run_event_loop_until_quit();
    timer.stop();
    if let Some(mut session) = vpn.borrow_mut().session.take() {
        session.stop();
        let _ = runtime.block_on(session.task);
    }
    if let Some(t) = tg.borrow_mut().take() {
        let _ = t.stop.send(());
        let _ = runtime.block_on(t.task);
    }
    if writable {
        ui.prefs().save(&store)?;
    }
    result?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn journal_only_refreshes_when_changed() {
        let journal = Journal::default();
        assert_eq!(journal.take_update(), None);
        for i in 0..35 {
            journal.push(&format!("host-{i}"));
        }
        let text = journal.take_update().unwrap();
        assert_eq!(text.lines().count(), 32);
        assert_eq!(text.lines().next(), Some("host-34"));
        assert_eq!(text.lines().last(), Some("host-3"));
        assert_eq!(journal.take_update(), None);
    }

    fn snapshot(ui: &Desktop, shot: i32, width: f32, height: f32) {
        ui.window().set_size(slint::LogicalSize::new(width, height));
        slint::platform::update_timers_and_animations();
        // Advance the mock clock through both the page change and its transition.
        i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(32));
        slint::platform::update_timers_and_animations();
        i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(300));
        slint::platform::update_timers_and_animations();
        let image = ui.window().take_snapshot().unwrap();
        assert_eq!(
            (image.width(), image.height()),
            (width as u32, height as u32)
        );
        if let Some(dir) = std::env::var_os("BYDLO_SCREENSHOTS") {
            let path = std::path::PathBuf::from(dir).join(format!("desktop-{shot}.png"));
            let mut encoder = png::Encoder::new(
                std::fs::File::create(path).unwrap(),
                image.width(),
                image.height(),
            );
            encoder.set_color(png::ColorType::Rgba);
            encoder
                .write_header()
                .unwrap()
                .write_image_data(image.as_bytes())
                .unwrap();
        }
    }

    #[test]
    fn mock_desktop_session() {
        use i_slint_backend_testing::{TestingBackend, TestingBackendOptions};
        slint::platform::set_platform(Box::new(TestingBackend::new(TestingBackendOptions {
            mock_time: true,
            threading: false,
            renderer_name: Some("software".into()),
        })))
        .unwrap();
        let runtime = Runtime::new().unwrap();
        let _guard = runtime.enter();
        let policy = SafetyPolicy::from_sources(|_| None, ["--mock"]);
        let ui = Desktop::new().unwrap();
        ui.set_mock(true);
        ui.set_windows(true);
        let mut vpn = Vpn::default();
        assert!(!ui.menu().enabled);
        ui.add(
            &mut vpn.profiles,
            desktop::parse_subscription(
                "socks://example.org:1080#Helsinki\nsocks://example.net:1080#Tokyo",
            )
            .unwrap(),
        );
        ui.set_selected(1);
        ui.show().unwrap();

        let store = Store::at("unused".into());
        ui.set_selected(2);
        assert!(!ui.menu().enabled);
        ui.set_selected(1);
        ui.set_downloading(true);
        vpn.toggle(&ui, policy, &store);
        assert!(vpn.session.is_none());
        ui.set_downloading(false);
        assert!(ui.menu().enabled);
        vpn.toggle(&ui, policy, &store);
        for _ in 0..100 {
            vpn.poll(&ui);
            if ui.get_phase() == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(ui.get_phase(), 2);
        let tg = tools(&ui, policy, Journal::default());
        ui.invoke_telegram();
        assert!(ui.get_tg() && tg.borrow().is_none());
        for shot in 0..9 {
            let (width, height) = match shot {
                0..=2 => (1000., 660.),
                3..=5 => (380., 580.),
                _ => (420., 640.),
            };
            let page = shot % 3;
            ui.set_page(page);
            ui.set_en((3..6).contains(&shot));
            ui.set_theme(if shot < 3 || shot == 6 { 2 } else { 1 });
            snapshot(&ui, shot, width, height);
        }
        ui.invoke_telegram();
        assert!(!ui.get_tg());
        vpn.toggle(&ui, policy, &store);
        assert_eq!(ui.get_phase(), 3);
        assert!(!ui.menu().enabled);
        for _ in 0..100 {
            vpn.poll(&ui);
            if ui.get_phase() == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(ui.get_phase(), 0);
        assert_eq!(ui.get_failure(), 0);
        ui.set_page(0);
        ui.set_theme(2);
        snapshot(&ui, 12, 880., 600.);
        snapshot(&ui, 13, 380., 708.);
        ui.set_theme(1);
        snapshot(&ui, 9, 1000., 660.);
        ui.set_profiles(
            Rc::new(slint::VecModel::from(vec![ProfileRow {
                name: "A".repeat(80).into(),
                protocol: "SOCKS".into(),
            }]))
            .into(),
        );
        ui.set_selected(0);
        ui.set_failure(12);
        snapshot(&ui, 10, 380., 580.);
        ui.set_profiles(Default::default());
        ui.set_failure(0);
        assert!(!ui.menu().enabled);
        snapshot(&ui, 11, 380., 580.);
    }
}
