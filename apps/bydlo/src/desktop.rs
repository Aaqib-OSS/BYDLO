mod components;
mod import;
#[cfg(test)]
mod tests;
mod tools;
mod transfer;
mod vpn;

use crate::tray::{self, Action, MenuState};
use bydlo_runtime::{
    components::{Id, Package},
    desktop,
    network::{Client, Https, Purpose, Request, RequestLog},
    safety::{EngineMode, SafetyPolicy},
    storage::{Accent, Language as AppLanguage, Settings, Store, StoreError, Theme},
};
use slint::{CloseRequestResponse, ComponentHandle};
use std::{
    cell::RefCell,
    rc::Rc,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::runtime::Runtime;
use vpn::Vpn;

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
use bydlo_runtime::color::{self, Rgb};
use generated::{
    AccentPreset, ComponentRow, Desktop, Language, Metrics, Notice, Phase, RecoveryState,
};

impl Desktop {
    fn prefs(&self) -> Settings {
        Settings {
            language: Some(match self.get_language() {
                Language::Ru => AppLanguage::Ru,
                Language::En => AppLanguage::En,
            }),
            theme: match self.get_theme() {
                1 => Theme::Light,
                2 => Theme::Dark,
                _ => Theme::System,
            },
            accent: Rgb::parse(&self.get_accent_hex())
                .map(Accent)
                .unwrap_or_default(),
            tinted: self.get_tinted(),
            tray: self.get_minimize(),
            retry: self.get_retry(),
            bypass: self.get_except_ru(),
            system_proxy: self.get_system_proxy(),
            device_mode: self.get_device_mode(),
            ..Settings::default()
        }
    }
    fn configure(&self, p: &Settings) -> Result<(), slint::SelectBundledTranslationError> {
        self.set_app_version(bydlo_runtime::VERSION.into());
        self.set_nix_package(option_env!("BYDLO_NIX_PACKAGE") == Some("1"));
        components::show(self);
        self.set_local_proxy(desktop::LOCAL_PROXY.to_string().into());
        if let Ok(package) = Package::current(Id::OpenVpn) {
            self.set_openvpn_version(package.version().into());
        }
        self.apply_language(match p.language.unwrap_or_default() {
            AppLanguage::Ru => Language::Ru,
            AppLanguage::En => Language::En,
        })?;
        let weak = self.as_weak();
        self.on_select_language(move |language| {
            if let Some(ui) = weak.upgrade()
                && ui.apply_language(language).is_err()
            {
                ui.set_notice(Notice::LanguageSwitchFailed);
            }
        });
        self.set_theme(p.theme as i32);
        self.set_accent_presets(
            Rc::new(slint::VecModel::from(
                color::PRESETS
                    .iter()
                    .map(|&(seed, dark)| AccentPreset {
                        hex: seed.to_string().into(),
                        light: slint_color(seed),
                        dark: slint_color(dark),
                    })
                    .collect::<Vec<_>>(),
            ))
            .into(),
        );
        self.apply_accent(p.accent);
        let weak = self.as_weak();
        self.on_pick_accent(move |text, typed| {
            let Some(ui) = weak.upgrade() else {
                return false;
            };
            // While typing, wait for all six digits instead of flashing #RGB colours.
            let digits = text.trim().trim_start_matches('#').len();
            match Rgb::parse(&text) {
                Some(seed) if !typed || digits == 6 => {
                    ui.apply_accent(Accent(seed));
                    true
                }
                _ => false,
            }
        });
        self.set_tinted(p.tinted);
        self.set_minimize(p.tray);
        self.set_retry(p.retry);
        self.set_except_ru(p.bypass);
        self.set_system_proxy(p.system_proxy);
        self.set_device_mode(p.device_mode);
        Ok(())
    }

    fn apply_accent(&self, accent: Accent) {
        let palette = color::palette(accent.0);
        self.set_accent_hex(accent.0.to_string().into());
        self.set_accent_light(slint_color(palette.light));
        self.set_accent_dark(slint_color(palette.dark));
    }

    fn apply_language(
        &self,
        language: Language,
    ) -> Result<(), slint::SelectBundledTranslationError> {
        slint::select_bundled_translation(match language {
            Language::Ru => "ru",
            Language::En => "en",
        })?;
        self.set_language(language);
        Ok(())
    }
    fn menu(&self) -> MenuState {
        MenuState {
            labels: [
                self.get_tray_open(),
                self.get_tray_toggle(),
                self.get_tray_quit(),
            ],
            enabled: self.get_can_toggle(),
        }
    }
}

fn slint_color(Rgb(r, g, b): Rgb) -> slint::Color {
    slint::Color::from_rgb_u8(r, g, b)
}

type Network = Arc<Mutex<Client<Https>>>;

fn format_request(ui: &Desktop, request: &Request) -> String {
    let seconds = request
        .time
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let purpose = match request.purpose {
        Purpose::Subscription => ui.get_log_subscription(),
        Purpose::UpdateCheck => ui.get_log_update_check(),
        Purpose::ConnectionCheck => ui.get_log_connection_check(),
        Purpose::Latency => ui.get_log_latency(),
        Purpose::ProxyDomains => ui.get_log_proxy_domains(),
        Purpose::PeerLookup => ui.get_log_peer_lookup(),
        Purpose::Telegram => ui.get_log_telegram(),
    };
    format!(
        "{:02}:{:02}:{:02} UTC · {purpose} · {}",
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60,
        request.host
    )
}

fn window_actions(ui: &Desktop) {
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
}

fn tray_events(ui: &Desktop) -> impl FnMut(&Desktop) + use<> {
    let mut tray = tray::create(ui.menu());
    ui.set_has_tray(tray.is_some());
    move |ui| {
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
    }
}

fn journal(mut language: Language, log: RequestLog) -> impl FnMut(&Desktop) {
    let mut revision = 0;
    move |ui| {
        if language != ui.get_language() {
            language = ui.get_language();
            revision = 0;
        }
        if let Some((next, requests)) = log.snapshot_since(revision) {
            revision = next;
            let text = requests
                .iter()
                .rev()
                .map(|r| format_request(ui, r))
                .collect::<Vec<_>>()
                .join("\n");
            ui.set_journal(text.into());
        }
    }
}

type SaveTask = tokio::task::JoinHandle<Result<(), StoreError>>;

fn preferences(
    mut prefs: Settings,
    writable: bool,
    data: Arc<Store>,
    pending: Rc<RefCell<Option<SaveTask>>>,
) -> impl FnMut(&Desktop) {
    move |ui| {
        let current = ui.prefs();
        let mut saving = pending.borrow_mut();
        if let Some(task) = saving.take_if(|task| task.is_finished())
            && !matches!(tokio::runtime::Handle::current().block_on(task), Ok(Ok(())))
        {
            ui.set_notice(Notice::PreferencesSaveFailed);
        }
        if writable && saving.is_none() && prefs != current {
            prefs = current.clone();
            let store = data.clone();
            *saving = Some(tokio::task::spawn_blocking(move || {
                store.save_desktop(current)
            }));
        }
    }
}

pub(super) fn run(policy: SafetyPolicy) -> Result<(), Box<dyn std::error::Error>> {
    let runtime = Runtime::new()?;
    let _guard = runtime.enter();
    let store = Arc::new(Store::local()?);
    let ui = Desktop::new()?;
    ui.set_mock(policy.engine_mode() == EngineMode::Mock);
    ui.set_safe(policy.is_safe_dev());
    // Mock and Safe Dev do not read profiles from disk, so there is nothing to export.
    ui.set_transfer_available(!ui.get_mock() && !ui.get_safe());
    ui.set_windows(cfg!(windows));
    ui.set_appimage(desktop::appimage().is_some());
    ui.set_helper_installed(bydlo_runtime::helper_setup::installed());
    ui.global::<Metrics>()
        .set_touch(cfg!(target_os = "android"));
    ui.set_system_proxy_available(bydlo_runtime::recovery::system_proxy_available());
    ui.set_system_proxy_needs_helper(cfg!(target_os = "macos"));
    ui.set_device_mode_available(desktop::DEVICE_MODE);
    if let Ok(enabled) = desktop::autostart_enabled(policy) {
        ui.set_autostart(enabled);
        ui.set_autostart_available(true);
        let weak = ui.as_weak();
        ui.on_set_login(move |value| {
            let Some(ui) = weak.upgrade() else { return };
            if desktop::set_autostart(policy, value).is_ok() {
                ui.set_autostart(value);
            } else {
                ui.set_notice(Notice::AutostartFailed);
            }
        });
    }
    ui.set_zap_supported(cfg!(any(windows, target_os = "linux")));
    let prefs = store.settings().ok();
    ui.configure(prefs.as_ref().unwrap_or(&Settings::default()))?;
    if prefs.is_none() {
        ui.set_notice(Notice::PreferencesSaveFailed);
    }

    let vpn = Rc::new(RefCell::new(Vpn::default()));
    import::bind(&ui, vpn.clone(), store.clone())?;
    transfer::bind(&ui, vpn.clone(), store.clone());
    let client = Client::online(policy).ok();
    let log = client.as_ref().map(Client::request_log).unwrap_or_default();
    vpn.borrow_mut().log = log.clone();
    let client = client.map(|c| Arc::new(Mutex::new(c)));
    let tg = tools::telegram(&ui, policy, client, log.clone());
    let mut refresh_journal = journal(ui.get_language(), log);
    let zap = tools::zapret(&ui);
    vpn::bind(&ui, policy, vpn.clone(), store.clone());
    window_actions(&ui);

    ui.show()?;
    let mut poll_tray = tray_events(&ui);
    let weak = ui.as_weak();
    let state = vpn.clone();
    let telegram = tg.clone();
    let timer = slint::Timer::default();
    let writable = prefs.is_some();
    let writes = Rc::new(RefCell::new(None));
    let mut save = preferences(ui.prefs(), writable, store.clone(), writes.clone());
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(200),
        move || {
            let Some(ui) = weak.upgrade() else { return };
            state.borrow_mut().poll(&ui);
            zap(&ui);
            tools::poll(&ui, &telegram);
            poll_tray(&ui);
            save(&ui);
            refresh_journal(&ui);
        },
    );

    let result = slint::run_event_loop_until_quit();
    timer.stop();
    vpn.borrow_mut().stop(&runtime);
    tools::stop(&tg, &runtime);
    if let Some(task) = writes.borrow_mut().take() {
        let _ = runtime.block_on(task);
    }
    if writable {
        store.save_desktop(ui.prefs())?;
    }
    result?;
    Ok(())
}
