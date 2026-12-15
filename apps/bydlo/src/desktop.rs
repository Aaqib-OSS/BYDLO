use crate::tray::{self, Action, MenuState};
use bydlo_runtime::{
    IMPORT_BYTES,
    components::{Component, Engine, Id, Package},
    desktop::{self, ProfileError, Profiles, Session, SessionStats, openvpn},
    engines::{Error, State},
    network::{Client, Https, Purpose, Request, RequestLog},
    safety::{EngineMode, SafetyPolicy},
    storage::{Accent, Language as AppLanguage, Settings, Store, StoreError, Theme},
    tg_ws::{TgWsProxy, domain_source},
};
use slint::{CloseRequestResponse, ComponentHandle};
use std::{
    cell::RefCell,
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
use generated::{Desktop, Language, Notice, Phase, ProfileRow};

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
            accent: match self.get_accent() {
                1 => Accent::Jade,
                2 => Accent::Copper,
                _ => Accent::Iris,
            },
            tinted: self.get_tinted(),
            tray: self.get_minimize(),
            retry: self.get_retry(),
            bypass: self.get_except_ru(),
            system_proxy: self.get_system_proxy(),
            ..Settings::default()
        }
    }
    fn configure(&self, p: &Settings) -> Result<(), slint::SelectBundledTranslationError> {
        self.set_app_version(
            concat!(
                env!("CARGO_PKG_VERSION_MAJOR"),
                ".",
                env!("CARGO_PKG_VERSION_MINOR")
            )
            .into(),
        );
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
        self.set_accent(p.accent as i32);
        self.set_tinted(p.tinted);
        self.set_minimize(p.tray);
        self.set_retry(p.retry);
        self.set_except_ru(p.bypass);
        self.set_system_proxy(p.system_proxy);
        Ok(())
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
    fn apply_profiles(&self, vpn: &mut Vpn, result: Result<ProfileUpdate, Notice>) {
        self.set_loading(false);
        let notice = match result {
            Ok(update) => {
                self.show_profiles(&update.profiles, update.index);
                vpn.profiles = update.profiles;
                update.notice
            }
            Err(notice) => notice,
        };
        // A session may have failed while the worker was reading the vault.
        if !self.get_connection_error() && self.get_notice() != Notice::PreferencesSaveFailed {
            self.set_notice(notice);
        }
    }

    fn show_profiles(&self, profiles: &Profiles, index: usize) {
        let rows = profiles
            .labels()
            .map(|(name, protocol)| ProfileRow {
                name: name.into(),
                protocol: protocol.into(),
            })
            .collect::<Vec<_>>();
        self.set_profiles(Rc::new(slint::VecModel::from(rows)).into());
        self.set_selected(index as i32);
    }
}
enum Import {
    Clipboard(String),
    File(std::path::PathBuf, bool),
    /// Already parsed, for example an OpenVPN file after the login was entered.
    Ready(desktop::Subscription),
}
/// An OpenVPN file waiting for its login, with the file name as profile name.
type PendingLogin = (Box<openvpn::Config>, Option<String>);
enum Step {
    Import(Import),
    Login(PendingLogin),
}

impl Import {
    fn select(source: i32) -> Result<Option<Self>, Notice> {
        if source == 0 {
            let text = arboard::Clipboard::new()
                .and_then(|mut c| c.get_text())
                .map_err(|_| Notice::ReadFailed)?;
            if text.len() > IMPORT_BYTES {
                return Err(Notice::InvalidSubscription);
            }
            return Ok(Some(Self::Clipboard(text)));
        }
        let picker = rfd::FileDialog::new();
        let picker = if source == 2 {
            picker.add_filter("QR", &["png", "jpg", "jpeg"])
        } else {
            picker
        };
        Ok(picker.pick_file().map(|path| Self::File(path, source == 2)))
    }

    /// Read text sources once and recognize OpenVPN files before link parsing.
    fn resolve(self) -> Result<Step, Notice> {
        let (text, name) = match self {
            Self::Clipboard(text) => (text, None),
            Self::File(path, false) => {
                let mut bytes = Vec::new();
                std::fs::File::open(&path)
                    .and_then(|f| f.take(IMPORT_BYTES as u64 + 1).read_to_end(&mut bytes))
                    .map_err(|_| Notice::ReadFailed)?;
                if bytes.len() > IMPORT_BYTES {
                    return Err(Notice::ReadFailed);
                }
                let text = String::from_utf8(bytes).map_err(|_| Notice::InvalidSubscription)?;
                let name = path
                    .file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned());
                (text, name)
            }
            other => return Ok(Step::Import(other)),
        };
        if !desktop::is_openvpn(&text) {
            return Ok(Step::Import(Self::Clipboard(text)));
        }
        let config = openvpn::parse(&text).map_err(|_| Notice::OpenvpnRejected)?;
        if config.needs_credentials() {
            return Ok(Step::Login((Box::new(config), name)));
        }
        desktop::openvpn_import(config, name)
            .map(|data| Step::Import(Self::Ready(data)))
            .map_err(|_| Notice::OpenvpnRejected)
    }

    fn parse(self) -> Result<desktop::Subscription, Notice> {
        match self.resolve()? {
            Step::Login(_) => Err(Notice::InvalidLogin),
            Step::Import(Self::Ready(data)) => Ok(data),
            Step::Import(Self::Clipboard(text)) => {
                desktop::parse_subscription(&text).map_err(|_| Notice::InvalidSubscription)
            }
            Step::Import(Self::File(path, qr)) => {
                let mut bytes = Vec::new();
                std::fs::File::open(path)
                    .and_then(|f| f.take(IMPORT_BYTES as u64 + 1).read_to_end(&mut bytes))
                    .map_err(|_| Notice::ReadFailed)?;
                if bytes.len() > IMPORT_BYTES {
                    return Err(Notice::ReadFailed);
                }
                if qr {
                    desktop::parse_qr_image(&bytes).map_err(|_| Notice::InvalidQr)
                } else {
                    desktop::parse_subscription(
                        std::str::from_utf8(&bytes).map_err(|_| Notice::InvalidSubscription)?,
                    )
                    .map_err(|_| Notice::InvalidSubscription)
                }
            }
        }
    }
}

struct ProfileUpdate {
    profiles: Profiles,
    index: usize,
    notice: Notice,
}

impl ProfileUpdate {
    fn prepare(
        mut profiles: Profiles,
        store: Option<&Store>,
        source: Import,
        active: Option<usize>,
    ) -> Result<Self, Notice> {
        let data = source.parse()?;
        let skipped = !data.skipped.is_empty();
        let count = data.profiles.len();
        let first = if let Some(store) = store {
            let (saved, index) = profiles
                .import(store, data, active)
                .map_err(profile_error)?;
            profiles = saved;
            index
        } else {
            profiles.append(data).map_err(profile_error)?
        };
        let notice = if skipped || profiles.labels().len() - first < count {
            Notice::EntriesSkipped
        } else if active.is_some() {
            Notice::ProfilesAdded
        } else {
            Notice::None
        };
        Ok(Self {
            profiles,
            index: active.unwrap_or(first),
            notice,
        })
    }
}

fn profile_error(error: ProfileError) -> Notice {
    match error {
        ProfileError::Limit => Notice::ProfileLimit,
        ProfileError::Duplicate => Notice::DuplicateProfiles,
        ProfileError::Changed => Notice::ProfilesChanged,
        ProfileError::Vault(_) => Notice::VaultLocked,
        ProfileError::Recovery => Notice::ProfileRecoveryRequired,
        ProfileError::Store(_) => Notice::ProfileStorageFailed,
    }
}

fn update_profiles(
    ui: &Desktop,
    state: Rc<RefCell<Vpn>>,
    store: Arc<Store>,
    import: Option<Import>,
) {
    if ui.get_loading() {
        return;
    }
    let temporary = ui.get_mock() || ui.get_safe();
    let active = (ui.get_phase() != Phase::Idle).then(|| ui.get_selected() as usize);
    let profiles = state.borrow().profiles.clone();
    ui.set_loading(true);
    let weak = ui.as_weak();
    let work = tokio::task::spawn_blocking(move || {
        if let Some(source) = import {
            let source = match source.resolve() {
                Ok(Step::Import(source)) => source,
                Ok(Step::Login(pending)) => return Ok(Err(pending)),
                Err(notice) => return Err(notice),
            };
            ProfileUpdate::prepare(
                profiles,
                (!temporary).then_some(store.as_ref()),
                source,
                active,
            )
            .map(Ok)
        } else {
            Profiles::load(&store)
                .map(|profiles| {
                    Ok(ProfileUpdate {
                        profiles,
                        index: 0,
                        notice: Notice::None,
                    })
                })
                .map_err(profile_error)
        }
    });
    if slint::spawn_local(async move {
        let result = work.await.unwrap_or(Err(Notice::ProfileStorageFailed));
        if let Some(ui) = weak.upgrade() {
            match result {
                Ok(Err(pending)) => {
                    ui.set_loading(false);
                    state.borrow_mut().login = Some(pending);
                    ui.set_login_open(true);
                }
                Ok(Ok(update)) => ui.apply_profiles(&mut state.borrow_mut(), Ok(update)),
                Err(notice) => ui.apply_profiles(&mut state.borrow_mut(), Err(notice)),
            }
        }
    })
    .is_err()
    {
        ui.set_loading(false);
        ui.set_notice(Notice::ProfileStorageFailed);
    }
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
        Purpose::Component => ui.get_log_component(),
        Purpose::UpdateCheck => ui.get_log_update_check(),
        Purpose::ConnectionCheck => ui.get_log_connection_check(),
        Purpose::Latency => ui.get_log_latency(),
        Purpose::ProxyDomains => ui.get_log_proxy_domains(),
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

fn components(ui: &Desktop, store: &Store, client: Option<Network>) {
    let data = store.directory().to_owned();
    for kind in [Engine::SingBox, Engine::Xray] {
        let installed = Component::current(kind)
            .and_then(|c| c.package().resolve(&data, None))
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
        if ui.get_downloading() || ui.get_phase() != Phase::Idle || ui.get_safe() || ui.get_mock() {
            return;
        }
        ui.set_downloading(true);
        ui.set_notice(Notice::None);
        let data = data.clone();
        let weak = weak.clone();
        let client = client.clone();
        tokio::task::spawn_blocking(move || {
            let kind = if xray { Engine::Xray } else { Engine::SingBox };
            let ok = client.is_some_and(|client| {
                let Ok(mut client) = client.lock() else {
                    return false;
                };
                Component::current(kind).is_ok_and(|component| {
                    component
                        .download(&data, &mut client, &Default::default())
                        .is_ok()
                })
            });
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_downloading(false);
                if !ok {
                    ui.set_notice(Notice::DownloadFailed);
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
fn tools(
    ui: &Desktop,
    policy: SafetyPolicy,
    client: Option<Network>,
    log: RequestLog,
) -> Rc<RefCell<Option<Telegram>>> {
    let tool = Rc::new(RefCell::new(None::<Telegram>));
    let state = tool.clone();
    let weak = ui.as_weak();
    ui.on_copy_link(move || {
        if let Some(ui) = weak.upgrade() {
            ui.set_notice(if state.borrow().as_ref().is_some_and(|t| (t.copy)()) {
                Notice::LinkCopied
            } else {
                Notice::ReadFailed
            });
        }
    });
    let state = tool.clone();
    let weak = ui.as_weak();
    ui.on_telegram(move || {
        let Some(ui) = weak.upgrade() else { return };
        ui.set_notice(Notice::None);
        if ui.get_mock() {
            ui.set_tg(!ui.get_tg());
            return;
        }
        if ui.get_tool_busy() {
            return;
        }
        ui.set_tool_busy(true);
        let state = state.clone();
        let weak = weak.clone();
        let client = client.clone();
        let log = log.clone();
        if slint::spawn_local(async move {
            let current = state.borrow_mut().take();
            if let Some(t) = current {
                let _ = t.stop.send(());
                let result = t.task.await;
                if let Some(ui) = weak.upgrade() {
                    ui.set_tg(false);
                    ui.set_tool_busy(false);
                    if result.is_err() {
                        ui.set_notice(Notice::TelegramUnavailable);
                    }
                }
                return;
            }
            let result = tokio::spawn(async move {
                let proxy = TgWsProxy::bind(&policy, 0, TgWsProxy::generate_secret()?).await?;
                let proxy = match client {
                    Some(client) => proxy.with_domain_source(domain_source(client)),
                    None => proxy,
                };
                let link = proxy.link()?;
                Ok::<_, bydlo_runtime::tg_ws::Error>((proxy, link))
            })
            .await;
            let Some(ui) = weak.upgrade() else { return };
            ui.set_tool_busy(false);
            let Ok(Ok((proxy, link))) = result else {
                ui.set_notice(Notice::TelegramUnavailable);
                return;
            };
            let (stop, rx) = oneshot::channel();
            let task = tokio::spawn(async move {
                let _ = proxy
                    .serve(
                        async {
                            let _ = rx.await;
                        },
                        move |host| log.telegram(host),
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
        })
        .is_err()
        {
            ui.set_tool_busy(false);
            ui.set_notice(Notice::TelegramUnavailable);
        }
    });
    tool
}

/// Zapret runs in the helper. Returns the poll step for the UI timer.
fn zapret(ui: &Desktop) -> Box<dyn Fn(&Desktop)> {
    use bydlo_runtime::zapret::Platform;
    let platform = if cfg!(windows) {
        Platform::Windows
    } else {
        Platform::Linux
    };
    let strategies = platform.strategies();
    let labels: Vec<slint::SharedString> = strategies.iter().map(|s| s.label().into()).collect();
    ui.set_zap_strategies(Rc::new(slint::VecModel::from(labels)).into());
    #[cfg(any(windows, target_os = "linux"))]
    let slot = Rc::new(RefCell::new(None::<bydlo_runtime::zapret::ZapretSession>));
    #[cfg(any(windows, target_os = "linux"))]
    let state = slot.clone();
    let weak = ui.as_weak();
    ui.on_zapret(move || {
        let Some(ui) = weak.upgrade() else { return };
        ui.set_notice(Notice::None);
        let mock = ui.get_mock();
        if mock {
            ui.set_zap(!ui.get_zap());
        }
        #[cfg(any(windows, target_os = "linux"))]
        if !mock {
            use bydlo_runtime::zapret::{GameFilter, Settings, ZapretSession};
            if ui.get_zap_busy() {
                return;
            }
            let picked = usize::try_from(ui.get_zap_strategy())
                .ok()
                .and_then(|i| strategies.get(i));
            let Some(&strategy) = picked.or(strategies.first()) else {
                return;
            };
            let settings = Settings {
                strategy,
                game_filter: match ui.get_zap_game() {
                    1 => GameFilter::Tcp,
                    2 => GameFilter::Udp,
                    3 => GameFilter::All,
                    _ => GameFilter::Off,
                },
                include: String::new(),
                exclude: String::new(),
            };
            ui.set_zap_busy(true);
            let state = state.clone();
            let weak = weak.clone();
            if slint::spawn_local(async move {
                let current = state.borrow_mut().take();
                let (running, ok) = match current {
                    Some(session) => {
                        let stopped = tokio::spawn(session.stop()).await;
                        (false, matches!(stopped, Ok(Ok(()))))
                    }
                    None => match tokio::spawn(ZapretSession::start(settings)).await {
                        Ok(Ok(session)) => {
                            *state.borrow_mut() = Some(session);
                            (true, true)
                        }
                        _ => (false, false),
                    },
                };
                let Some(ui) = weak.upgrade() else { return };
                ui.set_zap(running);
                ui.set_zap_busy(false);
                if !ok {
                    ui.set_notice(Notice::ZapretFailed);
                }
            })
            .is_err()
            {
                ui.set_zap_busy(false);
                ui.set_notice(Notice::ZapretFailed);
            }
        }
    });
    #[cfg(any(windows, target_os = "linux"))]
    return Box::new(move |ui: &Desktop| {
        if slot.borrow().as_ref().is_some_and(|s| s.is_finished()) {
            slot.borrow_mut().take();
            ui.set_zap(false);
            ui.set_notice(Notice::ZapretFailed);
        }
    });
    #[cfg(not(any(windows, target_os = "linux")))]
    Box::new(|_: &Desktop| {})
}

#[derive(Default)]
struct Vpn {
    profiles: Profiles,
    session: Option<Session>,
    previous: Option<SessionStats>,
    login: Option<PendingLogin>,
}
impl Vpn {
    fn toggle(&mut self, ui: &Desktop, policy: SafetyPolicy, store: &Store) {
        if !ui.get_can_toggle() {
            return;
        }
        if let Some(session) = self.session.as_mut() {
            session.stop();
            ui.set_phase(Phase::Stopping);
            return;
        }
        ui.set_notice(Notice::None);
        if ui.get_safe() && !ui.get_mock() {
            ui.set_notice(Notice::SafetyLock);
            return;
        }
        self.session = self
            .profiles
            .connect(ui.get_selected() as usize, policy, ui.prefs(), store);
        if self.session.is_some() {
            ui.set_phase(Phase::Connecting);
        }
    }
    fn poll(&mut self, ui: &Desktop) {
        let Some(session) = self.session.as_mut() else {
            return;
        };
        if session.task.is_finished() {
            let result = tokio::runtime::Handle::current().block_on(&mut session.task);
            self.session = None;
            self.previous = None;
            ui.set_phase(Phase::Idle);
            let error = match result {
                Ok(Ok(())) => return,
                Ok(Err(Error::Missing(_))) => Notice::EngineMissing,
                Ok(Err(Error::Safety(_))) => Notice::SafetyLock,
                Ok(Err(Error::Proxy)) => Notice::ProxyRecoveryRequired,
                Ok(Err(Error::DriverRequired)) => Notice::DriverRequired,
                Ok(Err(Error::Unsupported)) => Notice::OpenvpnUnsupported,
                Ok(Err(Error::OpenVpnMissing)) => Notice::OpenvpnMissing,
                Ok(Err(Error::HelperRequired)) => Notice::HelperRequired,
                _ => Notice::ConnectionFailed,
            };
            ui.set_notice(error);
        } else {
            let phase = match session.state() {
                State::Running => Phase::Connected,
                State::Stopping => Phase::Stopping,
                _ => Phase::Connecting,
            };
            if phase != ui.get_phase() {
                ui.set_phase(phase);
            }
            if phase != Phase::Connected {
                self.previous = None;
                return;
            }
            let stats = session.stats();
            if self
                .previous
                .is_none_or(|prev| prev.seconds != stats.seconds)
            {
                let t = stats.seconds;
                ui.set_elapsed(format!("{:02}:{:02}:{:02}", t / 3600, t / 60 % 60, t % 60).into());
            }
            if self.previous.is_none_or(|prev| prev.bytes != stats.bytes) {
                ui.set_received(format_bytes(stats.bytes.map(|v| v.0)).into());
                ui.set_sent(format_bytes(stats.bytes.map(|v| v.1)).into());
            }
            self.previous = Some(stats);
        }
    }
}
/// Login for an imported OpenVPN file and the consented DCO driver setup.
fn openvpn_actions(ui: &Desktop, policy: SafetyPolicy, vpn: Rc<RefCell<Vpn>>, store: Arc<Store>) {
    let weak = ui.as_weak();
    let state = vpn.clone();
    ui.on_login_submit(move |user, password| {
        let Some(ui) = weak.upgrade() else { return };
        let Some((mut config, name)) = state.borrow_mut().login.take() else {
            return;
        };
        if config.set_credentials(&user, &password).is_err() {
            ui.set_notice(Notice::InvalidLogin);
            return;
        }
        match desktop::openvpn_import(*config, name) {
            Ok(data) => {
                update_profiles(&ui, state.clone(), store.clone(), Some(Import::Ready(data)))
            }
            Err(_) => ui.set_notice(Notice::OpenvpnRejected),
        }
    });
    ui.on_login_cancel(move || {
        vpn.borrow_mut().login.take();
    });
    let weak = ui.as_weak();
    ui.on_install_driver(move || {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_driver_busy() || ui.get_phase() != Phase::Idle {
            return;
        }
        ui.set_driver_busy(true);
        ui.set_notice(Notice::None);
        let weak = weak.clone();
        tokio::task::spawn_blocking(move || {
            let notice = match bydlo_runtime::engines::install_openvpn_driver(policy) {
                Ok(()) => Notice::DriverInstalled,
                Err(Error::Safety(_)) => Notice::SafetyLock,
                Err(Error::Unsupported) => Notice::OpenvpnUnsupported,
                Err(Error::OpenVpnMissing) => Notice::OpenvpnMissing,
                Err(Error::HelperRequired) => Notice::HelperRequired,
                Err(_) => Notice::DriverInstallFailed,
            };
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_driver_busy(false);
                ui.set_notice(notice);
            });
        });
    });
}
fn format_bytes(value: Option<u64>) -> String {
    let Some(bytes) = value else {
        return "—".into();
    };
    let mut size = bytes as f64;
    let mut unit = "B";
    for next in ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] {
        if size < 1024.0 {
            break;
        }
        unit = next;
        size /= 1024.0;
    }
    if unit == "B" {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {unit}")
    }
}

pub(super) fn run(policy: SafetyPolicy) -> Result<(), Box<dyn std::error::Error>> {
    let runtime = Runtime::new()?;
    let _guard = runtime.enter();
    let store = Arc::new(Store::local()?);
    let ui = Desktop::new()?;
    ui.set_mock(policy.engine_mode() == EngineMode::Mock);
    ui.set_safe(policy.is_safe_dev());
    ui.set_windows(cfg!(windows));
    ui.set_zap_supported(cfg!(any(windows, target_os = "linux")));
    let prefs = store.settings().ok();
    ui.configure(prefs.as_ref().unwrap_or(&Settings::default()))?;
    if prefs.is_none() {
        ui.set_notice(Notice::PreferencesSaveFailed);
    }
    let vpn = Rc::new(RefCell::new(Vpn::default()));
    if ui.get_mock() {
        let mut state = vpn.borrow_mut();
        state.profiles.append(desktop::parse_subscription(
            "socks://example.org:1080#Helsinki\nsocks://example.net:1080#Tokyo",
        )?)?;
        ui.show_profiles(&state.profiles, 0);
    }
    if !ui.get_mock() && !ui.get_safe() {
        update_profiles(&ui, vpn.clone(), store.clone(), None);
    }
    let client = Client::online(policy).ok();
    let log = client.as_ref().map(Client::request_log).unwrap_or_default();
    let client = client.map(|c| Arc::new(Mutex::new(c)));
    components(&ui, &store, client.clone());
    let tg = tools(&ui, policy, client, log.clone());
    let mut revision = 0;
    let mut language = ui.get_language();
    let zap = zapret(&ui);
    let weak = ui.as_weak();
    let state = vpn.clone();
    let profiles_store = store.clone();
    ui.on_import_source(move |source| {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_loading() {
            return;
        }
        ui.set_loading(true);
        let weak = ui.as_weak();
        let state = state.clone();
        let store = profiles_store.clone();
        // Let Slint close the popup before opening a native modal dialog.
        slint::Timer::single_shot(Duration::ZERO, move || {
            let Some(ui) = weak.upgrade() else { return };
            let selection = Import::select(source);
            ui.set_loading(false);
            match selection {
                Ok(Some(input)) => {
                    if !matches!(
                        ui.get_notice(),
                        Notice::PreferencesSaveFailed | Notice::ProxyRecoveryRequired
                    ) {
                        ui.set_notice(Notice::None);
                    }
                    update_profiles(&ui, state, store, Some(input))
                }
                Ok(None) => (),
                Err(notice) => ui.set_notice(notice),
            }
        });
    });
    openvpn_actions(&ui, policy, vpn.clone(), store.clone());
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
    let mut prefs = ui.prefs();
    let writes = Rc::new(RefCell::new(
        None::<tokio::task::JoinHandle<Result<(), StoreError>>>,
    ));
    let pending = writes.clone();
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(200),
        move || {
            let Some(ui) = weak.upgrade() else { return };
            state.borrow_mut().poll(&ui);
            zap(&ui);
            if telegram
                .borrow()
                .as_ref()
                .is_some_and(|t| t.task.is_finished())
            {
                telegram.borrow_mut().take();
                ui.set_tg(false);
                ui.set_notice(Notice::TelegramUnavailable);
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
            if language != ui.get_language() {
                language = ui.get_language();
                revision = 0;
            }
            if let Some((next, requests)) = log.snapshot_since(revision) {
                revision = next;
                let text = requests
                    .iter()
                    .rev()
                    .map(|r| format_request(&ui, r))
                    .collect::<Vec<_>>()
                    .join("\n");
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
    if let Some(task) = writes.borrow_mut().take() {
        let _ = runtime.block_on(task);
    }
    if writable {
        store.save_desktop(ui.prefs())?;
    }
    result?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unavailable_traffic_is_distinct_from_zero() {
        assert_eq!(format_bytes(None), "—");
        assert_eq!(format_bytes(Some(0)), "0 B");
        assert_eq!(format_bytes(Some(1536)), "1.5 KiB");
        assert_eq!(format_bytes(Some(1048576)), "1.0 MiB");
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

    fn click(ui: &Desktop, x: f32, y: f32) {
        use slint::platform::{PointerEventButton, WindowEvent};
        let position = slint::LogicalPosition::new(x, y);
        let button = PointerEventButton::Left;
        ui.window()
            .dispatch_event(WindowEvent::PointerMoved { position });
        ui.window()
            .dispatch_event(WindowEvent::PointerPressed { position, button });
        i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(50));
        ui.window()
            .dispatch_event(WindowEvent::PointerReleased { position, button });
    }

    #[test]
    fn import_errors_do_not_require_native_dialogs() {
        assert!(matches!(
            Import::Clipboard("bad".into()).parse(),
            Err(Notice::InvalidSubscription)
        ));
        assert!(matches!(
            Import::File("".into(), false).parse(),
            Err(Notice::ReadFailed)
        ));
        assert!(matches!(
            Import::File(
                std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
                true
            )
            .parse(),
            Err(Notice::InvalidQr)
        ));
    }

    #[test]
    fn openvpn_files_need_a_safe_config_and_ask_for_a_missing_login() {
        let base = "client\ndev tun\nremote vpn.example.org 1194\nauth-user-pass\n<ca>\n\
                    -----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n</ca>\n";
        let dir = std::env::temp_dir().join(format!("bydlo-ovpn-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("Office VPN.ovpn");
        std::fs::write(&file, base).unwrap();
        let step = Import::File(file, false).resolve();
        std::fs::remove_dir_all(&dir).unwrap();
        let Ok(Step::Login((mut config, name))) = step else {
            panic!("login expected");
        };
        assert_eq!(name.as_deref(), Some("Office VPN"));
        assert!(matches!(
            Import::Clipboard(base.into()).parse(),
            Err(Notice::InvalidLogin)
        ));
        assert!(config.set_credentials("alice", "line\nbreak").is_err());
        config.set_credentials("alice", "fake-secret").unwrap();
        let data = desktop::openvpn_import(*config, name).unwrap();
        let mut profiles = Profiles::default();
        profiles.append(data).unwrap();
        assert_eq!(
            profiles.labels().next(),
            Some(("Office VPN".to_owned(), "OpenVPN"))
        );
        for bad in ["script-security 2\nup x\n", "ca ca.crt\n", "plugin x\n"] {
            assert!(matches!(
                Import::Clipboard(format!("{base}{bad}")).parse(),
                Err(Notice::OpenvpnRejected)
            ));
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
        let imported = Settings {
            language: Some(AppLanguage::En),
            theme: Theme::Dark,
            accent: Accent::Jade,
            ..Settings::default()
        };
        ui.configure(&imported).unwrap();
        assert_eq!(ui.get_status(), "Disconnected");
        assert_eq!(ui.prefs(), imported);
        ui.configure(&Settings::default()).unwrap();
        assert_eq!(ui.get_status(), "Отключено");
        let request = Request {
            time: std::time::UNIX_EPOCH + Duration::from_secs(3723),
            purpose: Purpose::Component,
            host: "example.org".into(),
        };
        assert_eq!(
            format_request(&ui, &request),
            "01:02:03 UTC · Загрузка компонента · example.org"
        );
        assert_eq!(ui.menu().labels, ["Открыть", "Подключить", "Выйти"]);
        ui.invoke_select_language(Language::En);
        assert_eq!(ui.get_status(), "Disconnected");
        assert_eq!(ui.prefs().language, Some(AppLanguage::En));
        assert_eq!(
            format_request(&ui, &request),
            "01:02:03 UTC · Component download · example.org"
        );
        assert_eq!(ui.menu().labels, ["Open", "Connect", "Quit"]);
        ui.invoke_select_language(Language::Ru);
        assert_eq!(ui.get_status(), "Отключено");
        assert_eq!(ui.prefs().language, Some(AppLanguage::Ru));
        ui.set_mock(true);
        ui.set_windows(true);
        let mut vpn = Vpn::default();
        assert!(!ui.menu().enabled);
        assert_eq!(ui.get_phase(), Phase::Idle);
        assert_eq!(ui.get_notice(), Notice::None);
        // A late import result must preserve both session and preference errors.
        for notice in [Notice::ConnectionFailed, Notice::PreferencesSaveFailed] {
            ui.set_notice(notice);
            assert_eq!(
                ui.get_connection_error(),
                notice == Notice::ConnectionFailed
            );
            ui.apply_profiles(&mut vpn, Err(Notice::InvalidSubscription));
            assert_eq!(ui.get_notice(), notice);
        }
        ui.set_notice(Notice::None);
        vpn.profiles
            .append(
                desktop::parse_subscription(
                    "socks://example.org:1080#Helsinki\nsocks://example.net:1080#Tokyo",
                )
                .unwrap(),
            )
            .unwrap();
        ui.show_profiles(&vpn.profiles, 0);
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
        ui.set_loading(true);
        assert!(!ui.menu().enabled);
        ui.set_loading(false);
        ui.set_theme(2);
        assert!(ui.menu().enabled);
        vpn.toggle(&ui, policy, &store);
        assert_eq!(ui.get_phase(), Phase::Connecting);
        snapshot(&ui, 14, 820., 580.);
        for _ in 0..100 {
            vpn.poll(&ui);
            if ui.get_phase() == Phase::Connected {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(ui.get_phase(), Phase::Connected);
        assert_eq!(ui.get_received(), "—");
        assert_eq!(ui.get_sent(), "—");
        assert_eq!(ui.menu().labels[1], "Отключить");
        let tg = tools(&ui, policy, None, RequestLog::default());
        ui.invoke_telegram();
        assert!(ui.get_tg() && tg.borrow().is_none());
        let zap = zapret(&ui);
        ui.invoke_zapret();
        zap(&ui);
        assert!(ui.get_zap() && !ui.get_zap_busy());
        ui.invoke_zapret();
        assert!(!ui.get_zap());
        for shot in (0..9).chain(16..19) {
            let (width, height) = match shot {
                0..=2 => (1000., 660.),
                16..=18 => (820., 580.),
                3..=5 => (380., 580.),
                _ => (420., 640.),
            };
            let page = if shot >= 16 { shot - 16 } else { shot % 3 };
            ui.set_page(page);
            let language = if (3..6).contains(&shot) {
                Language::En
            } else {
                Language::Ru
            };
            ui.invoke_select_language(language);
            assert_eq!(
                ui.menu().labels[1],
                if language == Language::En {
                    "Disconnect"
                } else {
                    "Отключить"
                }
            );
            ui.set_theme(if shot < 3 || shot == 6 { 2 } else { 1 });
            snapshot(&ui, shot, width, height);
        }
        ui.set_page(0);
        let chosen = Rc::new(std::cell::Cell::new(-1));
        let selection = chosen.clone();
        ui.on_import_source(move |i| selection.set(i));
        for (shot, w, h, x, y, source) in [
            (20, 820., 580., 776., 99., 0),
            (21, 380., 580., 348., 309., 1),
            (22, 420., 640., 388., 339., 2),
        ] {
            ui.set_theme(if shot == 20 {
                2
            } else if shot == 21 {
                1
            } else {
                0
            });
            ui.invoke_select_language(if shot == 22 {
                Language::En
            } else {
                Language::Ru
            });
            ui.set_tinted(shot == 22);
            snapshot(&ui, shot + 3, w, h);
            click(&ui, x, y);
            snapshot(&ui, shot, w, h);
            click(&ui, x - 75., y + 71. + 36. * source as f32);
            assert_eq!(chosen.get(), source);
        }
        ui.invoke_select_language(Language::Ru);
        ui.set_tinted(false);
        ui.set_theme(2);
        let session = vpn.session.as_ref().unwrap().task.id();
        for (input, notice, count) in [
            ("socks://example.com:1080#Test", Notice::ProfilesAdded, 3),
            (
                "socks://example.com:1080#Test",
                Notice::DuplicateProfiles,
                3,
            ),
            ("invalid", Notice::InvalidSubscription, 3),
            (
                "socks://example.com:1080#Test\ninvalid\nsocks://example.org:1234#Other",
                Notice::EntriesSkipped,
                4,
            ),
        ] {
            ui.set_loading(true);
            assert!(ui.menu().enabled);
            let result = ProfileUpdate::prepare(
                vpn.profiles.clone(),
                None,
                Import::Clipboard(input.into()),
                Some(ui.get_selected() as usize),
            );
            ui.apply_profiles(&mut vpn, result);
            vpn.poll(&ui);
            assert_eq!(ui.get_phase(), Phase::Connected);
            assert_eq!(ui.get_selected(), 1);
            assert_eq!(vpn.profiles.labels().len(), count);
            assert_eq!(ui.get_notice(), notice);
            assert_eq!(vpn.session.as_ref().unwrap().task.id(), session);
            if notice == Notice::ProfilesAdded {
                snapshot(&ui, 26, 820., 580.);
            }
        }
        ui.set_notice(Notice::None);
        ui.invoke_telegram();
        assert!(!ui.get_tg());
        vpn.toggle(&ui, policy, &store);
        assert_eq!(ui.get_phase(), Phase::Stopping);
        ui.set_page(0);
        ui.set_theme(2);
        snapshot(&ui, 15, 380., 660.);
        assert!(!ui.menu().enabled);
        for _ in 0..100 {
            vpn.poll(&ui);
            if ui.get_phase() == Phase::Idle {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(ui.get_phase(), Phase::Idle);
        assert_eq!(ui.get_notice(), Notice::None);
        ui.set_page(0);
        ui.set_theme(2);
        snapshot(&ui, 12, 880., 600.);
        snapshot(&ui, 13, 380., 708.);
        let result = ProfileUpdate::prepare(
            vpn.profiles.clone(),
            None,
            Import::Clipboard("socks://example.net:1234#Offline".into()),
            None,
        );
        ui.apply_profiles(&mut vpn, result);
        assert_eq!(ui.get_selected(), 4);
        assert_eq!(ui.get_notice(), Notice::None);
        ui.set_selected(1);
        ui.set_notice(Notice::ConnectionFailed);
        snapshot(&ui, 19, 740., 580.);
        ui.set_notice(Notice::None);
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
        ui.set_notice(Notice::ProxyRecoveryRequired);
        snapshot(&ui, 10, 380., 580.);
        ui.set_profiles(Default::default());
        ui.set_notice(Notice::None);
        assert!(!ui.menu().enabled);
        snapshot(&ui, 11, 380., 580.);
        ui.show_profiles(&vpn.profiles, 0);
        for _ in 0..25 {
            vpn.toggle(&ui, policy, &store);
            assert_eq!(ui.menu().labels[1], "Отключить");
            vpn.toggle(&ui, policy, &store);
            for _ in 0..100 {
                vpn.poll(&ui);
                if vpn.session.is_none() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            assert!(vpn.session.is_none() && vpn.previous.is_none());
            assert_eq!(ui.menu().labels[1], "Подключить");
        }
        ui.hide().unwrap();
        let weak = ui.as_weak();
        drop(ui);
        assert!(weak.upgrade().is_none());
    }
}
