//! The VPN connection on Android (ADR-0012, ADR-0016). One value lives as long as the process,
//! so the connection survives the window. The window asks for a connection, `TunnelService`
//! brings the interface and this module runs the engine.
//!
//! The configuration stays in Rust: the service receives only interface settings.
use crate::{
    diagnostics::Diagnostics,
    engines::{
        self, State,
        library::{LibraryEngine, LibraryKind, Native},
    },
    safety::{GuardedAction, SafetyPolicy},
    storage::AndroidOptions,
};
use bydlo_core::{
    byedpi::{self, Strategy},
    engine::Engine,
    generate::{self, Mode, Routing},
    profile::{Credentials, ImportedProfile, Protocol, Secret},
    redaction::Event,
};
use std::{
    fmt::Write as _,
    num::NonZeroU16,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use thiserror::Error;
use tokio::sync::broadcast::{Receiver, error::RecvError};

#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum Error {
    #[error(transparent)]
    Engine(#[from] engines::Error),
    #[error("the user did not allow the VPN connection")]
    Permission,
    #[error("invalid name of an excluded application")]
    ExcludedApp,
    #[error("Android did not create the VPN interface")]
    Interface,
    #[error("could not resolve the WireGuard endpoint")]
    PeerDns,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Idle,
    Connecting,
    Connected { since: Instant },
    Stopping,
    Failed(Error),
}

/// What the notification of the local proxy shows, see `LocalProxyService.kt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyState {
    Connected = 1,
    Reconnecting = 2,
}

mod always_on;

/// Always-on retries are unbounded. Only a full minute online resets the delay.
/// Android supplies elapsed wall time from its monotonic boot clock.
pub fn managed_retry_ms(previous_ms: i64, connected_ms: i64) -> i64 {
    if connected_ms >= 60_000 {
        return 5_000;
    }
    previous_ms.saturating_mul(2).clamp(5_000, 60_000)
}

#[cfg(target_os = "android")]
pub use bydlo_platform::android::service_storage;

struct Plan {
    kind: LibraryKind,
    config: Secret<String>,
    interface: Option<String>,
    // Retain names so every new interface gets fresh addresses.
    peers: Option<Secret<String>>,
    bootstrap: Option<String>,
    request_port: Option<u16>,
    request_key: Option<Secret<String>>,
}

fn resolve_peers(
    text: &str,
    mut lookup: impl FnMut(&str) -> Option<std::net::IpAddr>,
) -> Option<Secret<String>> {
    let mut wg = bydlo_core::tunnel_import::wireguard(text).ok()?;
    for peer in &mut wg.peers {
        let host = &mut peer.endpoint.0;
        if host.parse::<std::net::IpAddr>().is_err() {
            *host = lookup(host)?.to_string();
        }
    }
    Some(generate::amneziawg(&wg).ok()?.uapi)
}

fn wireguard(profile: &ImportedProfile) -> Result<Plan, engines::Error> {
    let Credentials::AmneziaWg(text) = &profile.credentials else {
        return Err(generate::Error::Credentials.into());
    };
    let mut wg = bydlo_core::tunnel_import::wireguard(text.expose())
        .map_err(|_| generate::Error::Credentials)?;
    let mut pending = false;
    for peer in &mut wg.peers {
        if peer.endpoint.0.parse::<std::net::IpAddr>().is_err() {
            pending = true;
            // Only derive interface properties here. Never launch this temporary UAPI.
            peer.endpoint.0 = "192.0.2.1".into();
        }
    }
    let device = generate::amneziawg(&wg)?;
    let mut interface = format!("mtu {}\n", device.mtu.unwrap_or(1280));
    for address in device.addresses {
        let _ = writeln!(interface, "address {} {}", address.ip, address.bits);
    }
    for route in device.routes {
        let _ = writeln!(interface, "route {} {}", route.ip, route.bits);
    }
    for dns in device.dns {
        let _ = writeln!(interface, "dns {dns}");
    }
    Ok(Plan {
        kind: LibraryKind::AmneziaWg,
        bootstrap: None,
        request_port: None,
        request_key: None,
        peers: pending.then(|| Secret::new(text.expose().clone())),
        config: if pending {
            Secret::new(String::new())
        } else {
            device.uapi
        },
        interface: Some(interface),
    })
}

fn plan(
    profile: &ImportedProfile,
    routing: Routing<'_>,
    options: &AndroidOptions,
) -> Result<Plan, engines::Error> {
    if options.disable_xray
        && matches!(
            profile.profile.transport.as_deref(),
            Some("grpc" | "httpupgrade" | "xhttp" | "splithttp")
        )
    {
        return Err(engines::Error::Unsupported);
    }
    let protocol = &profile.profile.protocol;
    if *protocol == Protocol::AmneziaWg {
        if options.disable_awg {
            return Err(engines::Error::Unsupported);
        }
        return wireguard(profile);
    }
    // The user's own JSON names its engine and never gets the VPN interface (ADR-0017).
    let own = match protocol {
        Protocol::Custom { engine } => Some(*engine),
        _ => None,
    };
    let proxy = own.is_some() || (options.proxy && !protocol.requires_device_mode());
    let dns = match routing {
        Routing::Custom(rules) => rules.dns,
        _ => None,
    };
    let mode = if proxy {
        let port = crate::storage::local_proxy(options.proxy_port, true).port();
        Mode::Proxy(NonZeroU16::new(port).ok_or(engines::Error::PortUnavailable)?)
    } else {
        Mode::Tun
    };
    let mut request_key = None;
    let mut request_port = match mode {
        Mode::Proxy(port) => Some(port.get()),
        Mode::Tun => None,
    };
    let (kind, config) = if *protocol == Protocol::OpenVpn {
        if options.disable_sing_box {
            return Err(engines::Error::Unsupported);
        }
        (
            LibraryKind::SingBox,
            generate::android_openvpn(profile, routing)?,
        )
    } else {
        let mut result = Err(engines::Error::Unsupported);
        for (engine, kind, disabled) in [
            (
                Engine::SingBox,
                LibraryKind::SingBox,
                options.disable_sing_box,
            ),
            (Engine::Xray, LibraryKind::Xray, options.disable_xray),
        ] {
            if disabled || own.is_some_and(|own| own != engine) {
                continue;
            }
            match generate::generate(engine, profile, mode, routing) {
                Ok(input) => {
                    let config = match engine {
                        _ if proxy => generate::android_proxy(engine, input, dns)?,
                        Engine::SingBox => generate::android_tun(input.expose())?,
                        Engine::Xray => generate::android_xray(input.expose())?,
                    };
                    let config = if proxy {
                        config
                    } else {
                        let random =
                            getrandom::u32().map_err(|_| engines::Error::PortUnavailable)?;
                        let port = 49152 + (random % 16384) as u16;
                        request_port = Some(port);
                        let mut bytes = zeroize::Zeroizing::new([0u8; 16]);
                        getrandom::fill(&mut *bytes)
                            .map_err(|_| engines::Error::PortUnavailable)?;
                        let key = Secret::new(format!("{:032x}", u128::from_ne_bytes(*bytes)));
                        let protected = generate::android_requests(engine, &config, port, &key)?;
                        request_key = Some(key);
                        protected
                    };
                    result = Ok((kind, config));
                    break;
                }
                Err(error) => result = Err(error.into()),
            }
        }
        result?
    };
    Ok(Plan {
        kind,
        request_port,
        request_key,
        config,
        peers: None,
        bootstrap: crate::network::bootstrap_host(
            &profile.profile,
            false,
            cfg!(target_os = "android"),
        )
        .map(str::to_owned),
        interface: (!proxy).then(|| {
            // An OpenVPN profile keeps its own DNS servers.
            generate::android_vpn(dns.filter(|_| *protocol != Protocol::OpenVpn))
        }),
    })
}

fn byedpi_plan(strategy: Strategy, routing: Routing<'_>) -> Result<Plan, engines::Error> {
    let dns = match routing {
        Routing::Custom(rules) => rules.dns,
        _ => None,
    };
    Ok(Plan {
        peers: None,
        kind: LibraryKind::ByeDpi,
        bootstrap: None,
        request_port: None,
        request_key: None,
        config: byedpi::config(strategy, routing)?,
        // The notification must not call it a VPN connection.
        interface: Some(format!("title ByeDPI\n{}", byedpi::interface(dns))),
    })
}

fn exclude_apps(interface: &mut String, apps: &str) -> Result<(), Error> {
    // Package names must never introduce extra Builder commands.
    for name in generate::parse_packages(apps).ok_or(Error::ExcludedApp)? {
        let _ = writeln!(interface, "exclude {name}");
    }
    Ok(())
}

/// Excluded apps that are not on the device, for a warning (#942). They never stop a
/// connection: an app may have been removed later. The names go only to the window.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn missing(apps: &str, lookup: impl FnOnce(&str) -> Option<Vec<u8>>) -> String {
    let Some(names) = generate::parse_packages(apps).filter(|names| !names.is_empty()) else {
        // A malformed list has its own error.
        return String::new();
    };
    let names: Vec<_> = names.into_iter().collect();
    let reply = lookup(&names.join("\n")).and_then(|reply| String::from_utf8(reply).ok());
    let Some(reply) = reply else {
        return String::new();
    };
    let reply: Vec<_> = reply.lines().collect();
    names
        .iter()
        .map(String::as_str)
        .filter(|name| reply.contains(name))
        .collect::<Vec<_>>()
        .join(", ")
}

/// `components/android-engines/build.py` checks that the APK carries exactly these versions.
fn engine_versions(text: &mut String) {
    const LOCK: &str = include_str!("../../../components/components.lock.json");
    const AMNEZIAWG: &str = include_str!("../../../components/amneziawg-go/pins.json");
    const LIBRARY: &str = include_str!("../../../components/android-engines/pins.json");
    for (name, source, path) in [
        ("sing-box", LOCK, "/sing-box/schema"),
        ("xray", LOCK, "/xray/schema"),
        ("amneziawg", AMNEZIAWG, "/version"),
        ("byedpi", LIBRARY, "/byedpi/version"),
    ] {
        let source: Option<serde_json::Value> = serde_json::from_str(source).ok();
        let version = source.as_ref().and_then(|v| v.pointer(path)?.as_str());
        let _ = writeln!(text, "engine.{name}={}", version.unwrap_or("unknown"));
    }
}

struct Shared {
    session: i64,
    cancelled: Arc<AtomicBool>,
    status: Status,
    /// For the diagnostic report. A later connection does not clear it.
    last_error: Option<Error>,
    /// The configuration of the connection. It stays for a reconnection and ends with it.
    plan: Option<Arc<Plan>>,
    pinned: Option<Secret<String>>,
    /// The connection waits for its interface.
    waiting: bool,
    attempts: engines::Attempts,
    /// The engine has run, so its final failure is a lost connection.
    connected: bool,
    proxy: bool,
    /// The connection is a DPI bypass. It stays after a failure, for the message.
    byedpi: Option<Strategy>,
    #[cfg(target_os = "android")]
    manual: Option<Arc<ImportedProfile>>,
}

/// Lock order: `engine`, then `shared`. The window reads only `shared`, so a starting or
/// stopping engine never blocks it.
struct Tunnel<N> {
    policy: SafetyPolicy,
    engine: Mutex<LibraryEngine<N>>,
    shared: Mutex<Shared>,
    /// The channel keeps the latest events until somebody asks for a report.
    diagnostics: Mutex<(Receiver<Event>, Diagnostics<Error>)>,
}

impl Shared {
    fn fail(&mut self, error: Error) {
        self.last_error = Some(error);
        self.status = Status::Failed(error);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<N: Native> Tunnel<N> {
    fn new(policy: SafetyPolicy, engine: LibraryEngine<N>) -> Self {
        Self {
            policy,
            diagnostics: Mutex::new((engine.logs(), Diagnostics::default())),
            engine: Mutex::new(engine),
            shared: Mutex::new(Shared {
                session: 0,
                cancelled: Arc::default(),
                status: Status::Idle,
                last_error: None,
                plan: None,
                pinned: None,
                waiting: false,
                attempts: engines::Attempts::new(0, engines::RECONNECT_DELAY),
                connected: false,
                proxy: false,
                byedpi: None,
                #[cfg(target_os = "android")]
                manual: None,
            }),
        }
    }

    fn request_port(&self) -> Option<u16> {
        let shared = lock(&self.shared);
        if !matches!(shared.status, Status::Connected { .. }) {
            return None;
        }
        shared.plan.as_ref()?.request_port
    }

    fn request_proxy(&self, port: u16) -> Option<reqwest::Proxy> {
        let shared = lock(&self.shared);
        let plan = shared.plan.as_ref()?;
        if !matches!(shared.status, Status::Connected { .. }) || plan.request_port != Some(port) {
            return None;
        }
        let proxy = reqwest::Proxy::https(format!("http://127.0.0.1:{port}")).ok()?;
        Some(match &plan.request_key {
            Some(key) => proxy.basic_auth("app", key.expose()),
            None => proxy,
        })
    }

    fn session(&self) -> i64 {
        lock(&self.shared).session
    }

    fn status(&self) -> Status {
        lock(&self.shared).status
    }

    /// The report of the desktop app without its helper. Nothing is loaded or started for it.
    fn report(&self, device: bool, mock: bool, safe_dev: bool) -> String {
        let last_error = lock(&self.shared).last_error;
        let mut guard = lock(&self.diagnostics);
        let (events, diagnostics) = &mut *guard;
        diagnostics.receive(events);
        if let Some(error) = last_error {
            diagnostics.failure(error);
        }
        diagnostics.text(device, mock, safe_dev, engine_versions)
    }

    /// `retry` is the setting "Reconnect on failure".
    fn prepare(
        &self,
        profile: &ImportedProfile,
        routing: Routing<'_>,
        options: &AndroidOptions,
        retry: bool,
    ) -> Result<bool, Error> {
        self.enqueue(
            self.config(|| plan(profile, routing, options), &options.excluded_apps),
            retry,
            None,
        )
    }

    /// The same for the DPI bypass. It takes the place of a VPN connection.
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    fn prepare_byedpi(
        &self,
        strategy: Strategy,
        routing: Routing<'_>,
        excluded_apps: &str,
        retry: bool,
    ) -> Result<(), Error> {
        let config = self.config(|| byedpi_plan(strategy, routing), excluded_apps);
        self.enqueue(config, retry, Some(strategy)).map(drop)
    }

    fn enqueue(
        &self,
        config: Result<Plan, Error>,
        retry: bool,
        byedpi: Option<Strategy>,
    ) -> Result<bool, Error> {
        let mut shared = lock(&self.shared);
        if !matches!(shared.status, Status::Idle | Status::Failed(_)) {
            return Err(engines::Error::Busy.into());
        }
        shared.byedpi = byedpi;
        shared.session = shared.session.wrapping_add(1);
        shared.cancelled = Arc::default();
        match config {
            Ok(config) => {
                let device = config.interface.is_some();
                shared.proxy = !device;
                shared.pinned = None;
                shared.plan = Some(Arc::new(config));
                shared.waiting = true;
                let limit = if retry {
                    engines::RECONNECT_ATTEMPTS
                } else {
                    0
                };
                shared.attempts = engines::Attempts::new(limit, engines::RECONNECT_DELAY);
                shared.connected = false;
                shared.status = Status::Connecting;
                Ok(device)
            }
            Err(error) => {
                shared.fail(error);
                Err(error)
            }
        }
    }

    fn config(
        &self,
        plan: impl FnOnce() -> Result<Plan, engines::Error>,
        excluded_apps: &str,
    ) -> Result<Plan, Error> {
        self.policy
            .ensure_allowed(GuardedAction::StartEngine)
            .map_err(engines::Error::from)?;
        let mut plan = plan()?;
        if let Some(interface) = &mut plan.interface {
            self.policy
                .ensure_allowed(GuardedAction::PrivilegedOperation)
                .map_err(engines::Error::from)?;
            exclude_apps(interface, excluded_apps)?;
        }
        Ok(plan)
    }

    fn begin(&self) -> Option<String> {
        self.begin_with(|host| crate::network::android_peer(self.policy, host))
    }

    fn begin_with(&self, lookup: impl Fn(&str) -> Option<std::net::IpAddr>) -> Option<String> {
        self.policy
            .ensure_allowed(GuardedAction::PrivilegedOperation)
            .ok()?;
        let (session, plan) = {
            let shared = lock(&self.shared);
            (
                shared.session,
                shared.plan.clone().filter(|_| shared.waiting)?,
            )
        };
        // Only this attempt consumes the pinned document. Keep the named plan for retry.
        let Some(text) = &plan.peers else {
            let interface = plan.interface.clone()?;
            let pinned = plan
                .bootstrap
                .as_deref()
                .and_then(|host| crate::network::pin_endpoint(&plan.config, host, lookup(host)?));
            let mut shared = lock(&self.shared);
            if shared.session != session || !shared.waiting {
                return None;
            }
            shared.pinned = pinned;
            return Some(interface);
        };
        let config = resolve_peers(text.expose(), lookup);
        let mut shared = lock(&self.shared);
        if shared.session != session || !shared.waiting {
            return None;
        }
        let Some(config) = config else {
            shared.waiting = false;
            shared.plan = None;
            shared.fail(Error::PeerDns);
            return None;
        };
        shared.plan = Some(Arc::new(Plan {
            kind: LibraryKind::AmneziaWg,
            bootstrap: None,
            request_port: None,
            request_key: None,
            interface: plan.interface.clone(),
            config,
            peers: Some(Secret::new(text.expose().clone())),
        }));
        plan.interface.clone()
    }

    /// Starts the engine on the interface. Blocks until it is ready or has failed.
    #[cfg(test)]
    fn run(&self, tun: Option<i32>) -> bool {
        self.run_in(self.session(), tun)
    }

    fn run_in(&self, session: i64, tun: Option<i32>) -> bool {
        let mut engine = lock(&self.engine);
        let (config, cancelled, attempt) = {
            let mut shared = lock(&self.shared);
            let waiting = shared.session == session && shared.waiting;
            let plan = shared
                .plan
                .clone()
                .filter(|plan| waiting && plan.interface.is_some() == tun.is_some());
            let Some(plan) = plan else {
                return false;
            };
            shared.waiting = false;
            if plan.peers.is_some() && plan.config.expose().is_empty() {
                shared.fail(Error::PeerDns);
                return false;
            }
            (plan, shared.cancelled.clone(), shared.pinned.take())
        };
        let pinned = config
            .bootstrap
            .as_ref()
            .filter(|_| tun.is_none())
            .and_then(|host| {
                let ip = crate::network::android_peer(self.policy, host)?;
                crate::network::pin_endpoint(&config.config, host, ip)
            });
        let result = engine.start_cancellable(
            config.kind,
            attempt
                .as_ref()
                .or(pinned.as_ref())
                .unwrap_or(&config.config),
            tun,
            cancelled,
        );
        let mut shared = lock(&self.shared);
        // After a cancellation `end` waits for the engine and stops it.
        if shared.status == Status::Connecting {
            match result {
                Ok(()) => {
                    shared.connected = true;
                    shared.status = Status::Connected {
                        since: Instant::now(),
                    };
                }
                Err(error) => {
                    // A failed restart of a lost connection costs one attempt, see `retry`.
                    let again = shared.connected
                        && error.transient()
                        && !shared.cancelled.load(Ordering::Acquire);
                    if !again {
                        shared.plan = None;
                    }
                    shared.fail(error.into());
                }
            }
        }
        result.is_ok() && matches!(shared.status, Status::Connected { .. })
    }

    /// Blocks until the engine no longer runs.
    fn watch(&self, session: i64) {
        // Subscribe before the first look at the state, so no stop is missed.
        let (mut logs, state) = {
            let engine = lock(&self.engine);
            if self.session() != session {
                return;
            }
            (engine.logs(), engine.state())
        };
        while *state.borrow() == State::Running && self.session() == session {
            if logs.blocking_recv() == Err(RecvError::Closed) {
                break;
            }
        }
        let State::Failed(error) = *state.borrow() else {
            return;
        };
        let engine = lock(&self.engine);
        if self.session() != session || !matches!(self.status(), Status::Connected { .. }) {
            return;
        }
        // A terminated OpenVPN endpoint does not close the containing engine.
        // Finish teardown before exposing a state that admits the next start.
        engine.release_failed();
        let mut shared = lock(&self.shared);
        if shared.session == session
            && let Status::Connected { since } = shared.status
        {
            shared.attempts.worked_for(since.elapsed());
            if error != engines::Error::Exited {
                shared.plan = None;
            }
            shared.fail(error.into());
        }
    }

    /// After [`Self::watch`] or a failed [`Self::run`]: the pause before the next attempt, or
    /// `None` when the connection has ended. Then [`Self::begin`] and [`Self::run`] start it
    /// again. As on the desktop, only an unexpected exit starts the attempts. The plan is gone
    /// when nothing may be repeated.
    fn retry(&self, session: i64) -> Option<Duration> {
        let mut shared = lock(&self.shared);
        if shared.session != session {
            return None;
        }
        let failed = matches!(shared.status, Status::Failed(_)) && shared.plan.is_some();
        let Some(pause) = failed.then(|| shared.attempts.next()).flatten() else {
            shared.plan = None;
            return None;
        };
        shared.waiting = true;
        shared.status = Status::Connecting;
        Some(pause)
    }

    /// True once per connection that worked and then failed for good.
    fn lost(&self, session: i64) -> bool {
        let mut shared = lock(&self.shared);
        if shared.session != session {
            return false;
        }
        matches!(shared.status, Status::Failed(_)) && std::mem::take(&mut shared.connected)
    }

    /// The session of a local proxy that nobody serves yet.
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    fn unserved_proxy(&self) -> Option<i64> {
        let shared = lock(&self.shared);
        (shared.proxy && shared.waiting && !shared.connected).then_some(shared.session)
    }

    /// Runs the local proxy until it ends. `pause` waits before an attempt, `show` updates the
    /// notification.
    fn serve_proxy(
        &self,
        session: i64,
        pause: impl Fn(Duration),
        mut show: impl FnMut(ProxyState),
    ) {
        loop {
            if self.run_in(session, None) {
                show(ProxyState::Connected);
                self.watch(session);
            }
            let Some(delay) = self.retry(session) else {
                break;
            };
            show(ProxyState::Reconnecting);
            pause(delay);
        }
    }

    /// Shows the disconnection at once; [`Self::end`] then does it.
    fn cancel(&self) -> bool {
        let mut shared = lock(&self.shared);
        let active = matches!(shared.status, Status::Connecting | Status::Connected { .. });
        if active {
            shared.cancelled.store(true, Ordering::Release);
            shared.plan = None;
            shared.waiting = false;
            shared.connected = false;
            #[cfg(target_os = "android")]
            {
                shared.manual = None;
            }
            shared.status = Status::Stopping;
        }
        active
    }

    /// Ends the connection. Blocks until the engine has stopped. Without a connection it
    /// changes nothing.
    fn end(&self, error: Option<Error>) {
        self.cancel();
        let mut engine = lock(&self.engine);
        if self.status() != Status::Stopping {
            return;
        }
        let stopped = engine.stop().err().map(Error::Engine);
        let mut shared = lock(&self.shared);
        match error.or(stopped) {
            Some(error) => shared.fail(error),
            None => shared.status = Status::Idle,
        }
    }
}

#[cfg(target_os = "android")]
pub(crate) use process::profiles_changed;
#[cfg(target_os = "android")]
pub(crate) use process::request_proxy;
#[cfg(target_os = "android")]
pub use process::{
    active, begin, byedpi, cancel_start, close_window, connect, disconnect, end, lost,
    missing_apps, open_settings, report, request_port, restore, retry, run, run_proxy, session,
    start_byedpi, status, stop_proxy, tile_connect, tile_state, watch,
};

#[cfg(target_os = "android")]
mod process {
    use super::*;
    use crate::profiles::Profiles;
    use bydlo_platform::android::{engines::EngineLibrary, request_local_proxy, request_vpn};
    use std::sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering::Relaxed},
    };

    static SELECTED: AtomicUsize = AtomicUsize::new(0);

    fn tunnel() -> &'static Tunnel<&'static EngineLibrary> {
        static TUNNEL: OnceLock<Tunnel<&'static EngineLibrary>> = OnceLock::new();
        TUNNEL.get_or_init(|| {
            let policy = SafetyPolicy::from_process();
            Tunnel::new(policy, LibraryEngine::new(policy))
        })
    }

    /// Loopback HTTP entry of the running engine, including generated TUN profiles.
    pub fn request_port() -> Option<u16> {
        tunnel().request_port()
    }

    pub(crate) fn request_proxy(port: u16) -> Option<reqwest::Proxy> {
        tunnel().request_proxy(port)
    }

    pub fn status() -> Status {
        tunnel().status()
    }

    /// Prepares the connection and asks the activity to start the service. The result appears
    /// in [`status`].
    pub fn connect(
        profiles: &Profiles,
        index: usize,
        routing: Routing<'_>,
        options: &AndroidOptions,
        retry: bool,
    ) {
        let Some(profile) = profiles.0.get(index) else {
            return;
        };
        if let Ok(device) = tunnel().prepare(profile, routing, options, retry) {
            SELECTED.store(index, Relaxed);
            let requested = if device {
                lock(&tunnel().shared).manual = Some(profile.clone());
                request_vpn()
            } else {
                request_local_proxy()
            };
            if requested.is_err() {
                tunnel().end(Some(Error::Interface));
            }
        }
    }

    /// Asks for the VPN interface for ByeDPI. The result appears in [`status`] and [`byedpi`].
    pub fn start_byedpi(
        strategy: Strategy,
        routing: Routing<'_>,
        options: &AndroidOptions,
        retry: bool,
    ) {
        let apps = &options.excluded_apps;
        if tunnel()
            .prepare_byedpi(strategy, routing, apps, retry)
            .is_ok()
            && request_vpn().is_err()
        {
            tunnel().end(Some(Error::Interface));
        }
    }

    /// The strategy, if the connection of [`status`] is the DPI bypass.
    pub fn byedpi() -> Option<Strategy> {
        lock(&tunnel().shared).byedpi
    }

    pub fn open_settings() -> bool {
        let policy = tunnel().policy.with_process();
        policy
            .ensure_allowed(GuardedAction::PrivilegedOperation)
            .is_ok()
            && bydlo_platform::android::vpn_settings().is_ok()
    }

    /// Excluded apps that are not on this device, comma-separated.
    pub fn missing_apps(apps: &str) -> String {
        missing(apps, |names| {
            bydlo_platform::android::missing_packages(names).ok()
        })
    }

    pub fn tile_connect(
        directory: std::path::PathBuf,
        keys: impl bydlo_platform::KeyStore,
    ) -> bool {
        let store = crate::storage::Store::at(directory);
        let Some(index) = always_on::load_device(tunnel(), &store, keys, true) else {
            return false;
        };
        SELECTED.store(index, Relaxed);
        true
    }

    pub fn tile_state() -> i32 {
        let shared = lock(&tunnel().shared);
        if matches!(shared.status, Status::Idle | Status::Failed(_)) {
            return 0;
        }
        if shared.byedpi.is_some() || shared.proxy {
            return 3;
        }
        match shared.status {
            Status::Connected { .. } => 2,
            _ => 1,
        }
    }

    /// Only called on the service worker for an Android system start.
    pub fn restore(directory: std::path::PathBuf, keys: impl bydlo_platform::KeyStore) -> bool {
        let store = crate::storage::Store::at(directory);
        let Some(index) = always_on::restore(tunnel(), &store, keys) else {
            return false;
        };
        SELECTED.store(index, Relaxed);
        true
    }

    /// Follow the profile of the connection after a change of the list. `usize::MAX` stands
    /// for a profile that is gone.
    pub(crate) fn profiles_changed(successor: impl Fn(usize) -> Option<usize>) {
        let _ = SELECTED.fetch_update(Relaxed, Relaxed, |selected| {
            Some(successor(selected).unwrap_or(usize::MAX))
        });
    }

    pub fn report(device: bool, mock: bool, safe_dev: bool) -> String {
        tunnel().report(device, mock, safe_dev)
    }

    /// The profile of the current connection, for a window that opens later.
    pub fn active() -> Option<usize> {
        (byedpi().is_none() && !matches!(status(), Status::Idle | Status::Failed(_)))
            .then(|| SELECTED.load(Relaxed))
            .filter(|index| *index != usize::MAX)
    }

    /// Nobody can answer a permission request without the window. A running proxy stays.
    pub fn close_window() {
        if tunnel().unserved_proxy().is_some() {
            disconnect();
        }
    }

    /// For `LocalProxyService`: blocks until the proxy has ended. True if it was lost.
    pub fn run_proxy(show: impl FnMut(ProxyState)) -> bool {
        const STEP: Duration = Duration::from_millis(200);
        let Some(session) = tunnel().unserved_proxy() else {
            return false;
        };
        // The service ends soon after a disconnection, also during the pause.
        let pause = |delay: Duration| {
            let end = Instant::now() + delay;
            while Instant::now() < end
                && tunnel().session() == session
                && status() == Status::Connecting
            {
                std::thread::sleep(STEP.min(delay));
            }
        };
        tunnel().serve_proxy(session, pause, show);
        tunnel().lost(session)
    }

    /// Does not block, and never ends a device connection. `failed`: Android did not start the
    /// service.
    pub fn stop_proxy(failed: bool) {
        if !lock(&tunnel().shared).proxy {
            return;
        }
        if !failed {
            return disconnect();
        }
        let end = || end(Some(Error::Interface));
        if std::thread::Builder::new()
            .name("bydlo-disconnect".into())
            .spawn(end)
            .is_err()
        {
            end();
        }
    }

    /// Stops without blocking. The service sees that the engine has stopped and ends itself.
    pub fn disconnect() {
        if tunnel().cancel() {
            let spawned = std::thread::Builder::new()
                .name("bydlo-disconnect".into())
                .spawn(|| end(None));
            if spawned.is_err() {
                end(None);
            }
        }
    }

    /// For the service, see `Native.kt`.
    pub fn begin() -> Option<String> {
        tunnel().begin()
    }
    pub fn run(session: i64, tun: i32) -> bool {
        let profile = {
            let mut shared = lock(&tunnel().shared);
            if shared.session != session {
                return false;
            }
            shared.manual.take()
        };
        let running = tunnel().run_in(session, Some(tun));
        if running
            && tunnel().session() == session
            && matches!(status(), Status::Connected { .. })
            && let Some(profile) = profile
            && let Ok(store) = crate::storage::Store::local()
        {
            always_on::remember(
                &store,
                bydlo_platform::OsKeyring,
                SELECTED.load(Relaxed),
                &profile,
            );
        }
        running
    }
    /// Revoke may arrive while the service worker is blocked in native startup.
    pub fn cancel_start() {
        let shared = lock(&tunnel().shared);
        if shared.status == Status::Connecting {
            shared.cancelled.store(true, Ordering::Release);
        }
    }
    pub fn session() -> i64 {
        tunnel().session()
    }
    pub fn watch(session: i64) {
        tunnel().watch(session);
    }
    pub fn retry(session: i64) -> Option<Duration> {
        tunnel().retry(session)
    }
    pub fn lost(session: i64) -> bool {
        tunnel().lost(session)
    }
    pub fn end(error: Option<Error>) {
        tunnel().end(error);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engines::library::Sink;
    use std::{
        ffi::OsString,
        sync::atomic::{AtomicI32, AtomicU32, Ordering::SeqCst},
    };

    /// The library of one test. `load` is a plain function, so it finds the fake here.
    #[derive(Default)]
    struct Library {
        kind: AtomicI32,
        tun: AtomicI32,
        code: AtomicI32,
        starts: AtomicU32,
        document: Mutex<String>,
        sink: Mutex<Option<Sink>>,
        block_start: AtomicBool,
    }
    impl Native for Arc<Library> {
        fn start(
            &self,
            engine: i32,
            config: &str,
            tun: i32,
            sink: Sink,
            cancelled: Arc<AtomicBool>,
        ) -> Option<i32> {
            if engine == LibraryKind::ByeDpi as i32 {
                assert_eq!(tun, 7);
                assert!(config.starts_with("{\"args\":[\"-N\""));
            } else if engine == LibraryKind::AmneziaWg as i32 {
                assert_eq!(tun, 7);
                assert!(config.starts_with("private_key="));
            } else {
                assert!(config.contains("example.org"));
                assert!(matches!(tun, -1 | 7));
            }
            *lock(&self.document) = config.to_owned();
            self.kind.store(engine, SeqCst);
            self.tun.store(tun, SeqCst);
            self.starts.fetch_add(1, SeqCst);
            *lock(&self.sink) = Some(sink);
            if self.block_start.load(SeqCst) {
                let deadline = Instant::now() + Duration::from_secs(5);
                while !cancelled.load(SeqCst) {
                    assert!(Instant::now() < deadline, "start was never cancelled");
                    std::thread::yield_now();
                }
                // Simulate a successful reply racing with cancellation.
                return Some(0);
            }
            Some(self.code.load(SeqCst))
        }
        fn stop(&self) -> i32 {
            *lock(&self.sink) = None;
            0
        }
    }

    thread_local! {
        static LIBRARY: Arc<Library> = Arc::default();
    }
    fn load() -> Option<Arc<Library>> {
        Some(LIBRARY.with(Arc::clone))
    }
    /// A policy without the lock is safe here: the fake library starts nothing.
    fn tunnel(variable: &'static str) -> Tunnel<Arc<Library>> {
        let policy = SafetyPolicy::from_sources(
            |name| (name == variable).then(|| OsString::from("1")),
            std::iter::empty::<OsString>(),
        );
        Tunnel::new(policy, LibraryEngine::with_loader(policy, load))
    }
    fn prepare(tunnel: &Tunnel<Arc<Library>>, link: &str) -> Result<(), Error> {
        let profile = bydlo_core::import::parse_link(link).unwrap();
        tunnel
            .prepare(
                &profile,
                Routing::EXCEPT_RUSSIAN,
                &AndroidOptions::default(),
                false,
            )
            .map(|_| ())
    }
    const LINK: &str = "https://user:fake-secret@example.org:443";

    #[test]
    fn safety_lock_and_mock_mode_refuse_before_the_service_starts() {
        for variable in [crate::safety::SAFE_DEV_VAR, crate::safety::MOCK_VAR] {
            let tunnel = tunnel(variable);
            let error = prepare(&tunnel, LINK).unwrap_err();
            assert!(matches!(error, Error::Engine(engines::Error::Safety(_))));
            assert_eq!(tunnel.status(), Status::Failed(error));
            assert_eq!(tunnel.begin(), None);
            assert!(!tunnel.run(Some(7)));
            let profile = bydlo_core::import::parse_link(LINK).unwrap();
            let options = AndroidOptions {
                proxy: true,
                ..Default::default()
            };
            assert_eq!(
                tunnel.prepare(&profile, Routing::All, &options, false),
                Err(error)
            );
            assert!(!tunnel.run(None));
        }
        assert_eq!(LIBRARY.with(|l| l.starts.load(SeqCst)), 0);
    }

    #[test]
    fn byedpi_takes_the_place_of_a_connection() {
        let blocked = tunnel(crate::safety::SAFE_DEV_VAR);
        let start = |tunnel: &Tunnel<_>, apps| {
            tunnel.prepare_byedpi(Strategy::AUTO, Routing::EXCEPT_RUSSIAN, apps, true)
        };
        assert!(matches!(
            start(&blocked, ""),
            Err(Error::Engine(engines::Error::Safety(_)))
        ));
        assert_eq!(blocked.begin(), None);

        let tunnel = tunnel("");
        start(&tunnel, "org.example.app").unwrap();
        assert_eq!(lock(&tunnel.shared).byedpi, Some(Strategy::AUTO));
        let settings = tunnel.begin().unwrap();
        assert!(settings.starts_with("title ByeDPI\nmtu "));
        assert!(settings.contains("exclude org.example.app\n") && !settings.contains("::"));
        assert!(tunnel.run(Some(7)));
        assert_eq!(
            LIBRARY.with(|lib| lib.kind.load(SeqCst)),
            LibraryKind::ByeDpi as i32
        );
        // Neither replaces the other.
        assert_eq!(prepare(&tunnel, LINK), Err(engines::Error::Busy.into()));
        assert_eq!(lock(&tunnel.shared).byedpi, Some(Strategy::AUTO));
        tunnel.end(None);
        prepare(&tunnel, LINK).unwrap();
        assert_eq!(lock(&tunnel.shared).byedpi, None);
        assert_eq!(start(&tunnel, ""), Err(engines::Error::Busy.into()));
        assert_eq!(lock(&tunnel.shared).byedpi, None);
        tunnel.end(None);
        assert_eq!(start(&tunnel, "bad name"), Err(Error::ExcludedApp));
        assert_eq!(tunnel.status(), Status::Failed(Error::ExcludedApp));
        assert_eq!(lock(&tunnel.shared).byedpi, Some(Strategy::AUTO));
    }

    #[derive(Clone, Copy)]
    struct TestKey(u8);

    impl bydlo_platform::KeyStore for TestKey {
        fn load(&self) -> Result<Option<Vec<u8>>, bydlo_platform::KeyringUnavailable> {
            Ok(Some(vec![self.0; 32]))
        }
        fn save(&self, _: &[u8]) -> Result<(), bydlo_platform::KeyringUnavailable> {
            panic!("restore must never generate a replacement key")
        }
    }

    #[test]
    fn always_on_requires_a_saved_binding_and_respects_safety_and_settings() {
        use crate::{
            storage::{Settings, State as Saved, Store},
            vault::Vault,
        };
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().to_owned());
        let key = TestKey(7);
        let vault = Vault::new(&store, key);
        let profile = || bydlo_core::import::parse_link(LINK).unwrap();
        let mut state = Saved::default();
        state
            .profiles
            .push(vault.insert_profile("chosen".into(), profile()).unwrap());
        state.profiles.push(
            vault
                .insert_profile(
                    "other".into(),
                    bydlo_core::import::parse_link("socks://example.org:444").unwrap(),
                )
                .unwrap(),
        );
        store.save(&state).unwrap();
        let session = tunnel("");
        assert_eq!(always_on::restore(&session, &store, key), None);
        always_on::remember(&store, key, 0, &profile());
        let options = AndroidOptions {
            proxy: true,
            excluded_apps: "org.example.app".into(),
            ..Default::default()
        };
        store
            .save_desktop(Settings {
                android: Some(options),
                bypass: true,
                ..Default::default()
            })
            .unwrap();
        state.settings = store.settings().unwrap();
        assert_eq!(state.settings.last_android_vpn.as_deref(), Some("chosen"));
        state.profiles.swap(0, 1);
        store.save(&state).unwrap();
        for variable in [crate::safety::SAFE_DEV_VAR, crate::safety::MOCK_VAR] {
            let blocked = tunnel(variable);
            assert_eq!(always_on::restore(&blocked, &store, key), None);
            assert_eq!(blocked.begin(), None);
        }
        assert_eq!(always_on::restore(&session, &store, TestKey(2)), None);
        assert_eq!(always_on::restore(&session, &store, key), Some(1));
        assert!(session.begin().unwrap().contains("exclude org.example.app"));
        assert!(!session.run(None));
        assert!(session.run(Some(7)));
        assert_eq!(always_on::restore(&session, &store, key), None);
        session.end(None);
        state.settings.android = Some(AndroidOptions {
            disable_sing_box: true,
            disable_xray: true,
            ..Default::default()
        });
        store.save(&state).unwrap();
        assert_eq!(always_on::restore(&session, &store, key), None);
        state.settings.android = None;
        state.profiles.pop();
        store.save(&state).unwrap();
        assert_eq!(always_on::restore(&session, &store, key), None);
        assert_eq!(session.begin(), None);
        assert_eq!(LIBRARY.with(|lib| lib.starts.load(SeqCst)), 1);
    }

    #[test]
    fn chosen_port_dns_and_exclusions_reach_the_engine() {
        let profile = bydlo_core::import::parse_link("socks://example.org:1234").unwrap();
        let rules = generate::Rules {
            domains: generate::parse_domains("bank.example").unwrap(),
            dns: Some([9, 9, 9, 9].into()),
            ..Default::default()
        };
        for xray in [false, true] {
            let mut options = AndroidOptions {
                disable_sing_box: xray,
                proxy_port: NonZeroU16::new(2080),
                ..Default::default()
            };
            let device = plan(&profile, Routing::Custom(&rules), &options).unwrap();
            assert!(device.interface.unwrap().contains("dns 9.9.9.9\n"));
            assert!(device.config.expose().contains("bank.example"));
            options.proxy = true;
            let proxy = plan(&profile, Routing::Custom(&rules), &options).unwrap();
            assert!(proxy.interface.is_none());
            assert!(proxy.config.expose().contains("2080"));
            assert!(proxy.config.expose().contains("bank.example"));
            // Xray resolves names with the system.
            assert_eq!(proxy.config.expose().contains("9.9.9.9"), !xray);
        }
    }

    #[test]
    fn proxy_never_requests_an_interface_and_obeys_engine_switches() {
        let tunnel = tunnel("");
        let profile = bydlo_core::import::parse_link("socks://example.org:1234").unwrap();
        let mut options = AndroidOptions {
            proxy: true,
            ..Default::default()
        };
        for kind in [LibraryKind::SingBox, LibraryKind::Xray] {
            let config = plan(&profile, Routing::All, &options).unwrap();
            assert!(config.config.expose().contains("127.0.0.1"));
            assert!(config.config.expose().contains("1080"));
            assert!(
                !tunnel
                    .prepare(&profile, Routing::All, &options, false)
                    .unwrap()
            );
            assert_eq!(tunnel.begin(), None);
            assert!(!tunnel.run(Some(7)));
            assert!(tunnel.run(None));
            LIBRARY.with(|lib| {
                assert_eq!(lib.kind.load(SeqCst), kind as i32);
                assert_eq!(lib.tun.load(SeqCst), -1);
            });
            tunnel.end(None);
            options.disable_sing_box = true;
        }
        options.disable_xray = true;
        assert_eq!(
            tunnel.prepare(&profile, Routing::All, &options, false),
            Err(Error::Engine(engines::Error::Unsupported))
        );
    }

    #[test]
    fn own_json_is_always_a_local_proxy_of_its_engine() {
        let sing = r#"{"outbounds":[{"type":"direct","tag":"own.example.org"}]}"#;
        let xray = r#"{"outbounds":[{"protocol":"freedom","tag":"own.example.org"}]}"#;
        for (engine, text, kind) in [
            (Engine::SingBox, sing, LibraryKind::SingBox),
            (Engine::Xray, xray, LibraryKind::Xray),
        ] {
            let tunnel = tunnel("");
            let profile = bydlo_core::custom::profile(engine, text, None).unwrap();
            // Whole device mode is the default.
            let mut options = AndroidOptions::default();
            let plan = plan(&profile, Routing::EXCEPT_RUSSIAN, &options).unwrap();
            assert!(plan.interface.is_none());
            let config = plan.config.expose();
            assert!(config.contains("127.0.0.1") && config.contains("1080"));
            assert!(config.contains("own") && !config.contains("xn--p1ai"));
            assert!(
                !tunnel
                    .prepare(&profile, Routing::All, &options, false)
                    .unwrap()
            );
            assert_eq!(tunnel.begin(), None);
            assert!(tunnel.run(None));
            assert_eq!(LIBRARY.with(|lib| lib.kind.load(SeqCst)), kind as i32);
            tunnel.end(None);
            match engine {
                Engine::SingBox => options.disable_sing_box = true,
                Engine::Xray => options.disable_xray = true,
            }
            assert_eq!(
                tunnel.prepare(&profile, Routing::All, &options, false),
                Err(Error::Engine(engines::Error::Unsupported))
            );
        }
    }

    #[test]
    fn xray_device_uses_only_valid_package_names() {
        let tunnel = tunnel("");
        let profile = bydlo_core::import::parse_link("socks://example.org:1234").unwrap();
        let mut options = AndroidOptions {
            disable_sing_box: true,
            excluded_apps: "com.example.one, org.example.two".into(),
            ..Default::default()
        };
        assert!(
            tunnel
                .prepare(&profile, Routing::EXCEPT_RUSSIAN, &options, false)
                .unwrap()
        );
        assert!(
            tunnel
                .begin()
                .unwrap()
                .ends_with("exclude com.example.one\nexclude org.example.two\n")
        );
        assert!(!tunnel.run(None));
        assert!(tunnel.run(Some(7)));
        assert_eq!(
            LIBRARY.with(|lib| lib.kind.load(SeqCst)),
            LibraryKind::Xray as i32
        );
        tunnel.end(None);
        options.excluded_apps = "org.example.app\nroute 0.0.0.0 0".into();
        assert_eq!(
            tunnel.prepare(&profile, Routing::All, &options, false),
            Err(Error::ExcludedApp)
        );
        assert_eq!(tunnel.begin(), None);
        // The report says that the list was refused, never what is in it.
        assert!(!tunnel.report(true, false, false).contains("org.example"));
    }

    #[test]
    fn missing_excluded_apps_are_named_but_never_stop_a_connection() {
        let apps = "org.example.typo, com.example.bank,org.example.removed";
        let reply = |names: &str| {
            assert_eq!(
                names,
                "com.example.bank\norg.example.removed\norg.example.typo"
            );
            Some(b"org.example.removed\norg.example.typo\nnot.asked".to_vec())
        };
        assert_eq!(
            missing(apps, reply),
            "org.example.removed, org.example.typo"
        );
        assert_eq!(missing(apps, |_| Some(Vec::new())), "");
        assert_eq!(missing(apps, |_| None), "");
        for nothing_to_ask in ["", " , ", "not a package"] {
            assert_eq!(missing(nothing_to_ask, |_| panic!("asked")), "");
        }
        // The service still gets every name, also after the app was removed.
        let tunnel = tunnel("");
        let profile = bydlo_core::import::parse_link(LINK).unwrap();
        let options = AndroidOptions {
            excluded_apps: apps.into(),
            ..Default::default()
        };
        assert_eq!(
            tunnel.prepare(&profile, Routing::All, &options, false),
            Ok(true)
        );
        let interface = tunnel.begin().unwrap();
        for name in ["bank", "removed", "typo"] {
            assert!(interface.contains(&format!("example.{name}\n")));
        }
        assert!(!tunnel.report(true, false, false).contains("example."));
        tunnel.end(None);
    }

    #[test]
    fn wireguard_passes_only_interface_data_to_android() {
        let text = "[Interface]\nPrivateKey=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress=10.8.0.2/32\nDNS=1.1.1.1\n[Peer]\nPublicKey=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nEndpoint=192.0.2.1:51820\nAllowedIPs=10.1.2.3/16\n";
        let named = text.replace("192.0.2.1", "peer.example");
        assert!(resolve_peers(&named, |_| None).is_none());
        for ip in ["192.0.2.1", "192.0.2.2"] {
            let config = resolve_peers(&named, |host| {
                assert_eq!(host, "peer.example");
                ip.parse().ok()
            })
            .unwrap();
            assert!(config.expose().contains(&format!("endpoint={ip}:51820")));
        }
        let data = crate::import::amneziawg_import(text, None).unwrap();
        let profile = &data.profiles[0];
        let tunnel = tunnel("");
        let mut options = AndroidOptions {
            proxy: true,
            ..Default::default()
        };
        assert!(
            tunnel
                .prepare(profile, Routing::All, &options, false)
                .unwrap()
        );
        assert_eq!(
            tunnel.begin().unwrap(),
            "mtu 1280\naddress 10.8.0.2 32\nroute 10.1.0.0 16\ndns 1.1.1.1\n"
        );
        assert!(tunnel.run(Some(7)));
        assert_eq!(
            LIBRARY.with(|lib| lib.kind.load(SeqCst)),
            LibraryKind::AmneziaWg as i32
        );
        tunnel.end(None);
        options.disable_awg = true;
        assert!(
            tunnel
                .prepare(profile, Routing::All, &options, false)
                .is_err()
        );
    }

    #[test]
    fn openvpn_runs_in_sing_box() {
        let text = "client\ndev tun\nremote vpn.example.org 1194\n\
                    <ca>\n-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n</ca>\n\
                    <auth-user-pass>\nuser\nfake-secret\n</auth-user-pass>\n";
        let config = bydlo_core::openvpn::parse(text).unwrap();
        let profile = config.into_profile(None).unwrap();
        let tunnel = tunnel("");
        tunnel
            .prepare(&profile, Routing::All, &AndroidOptions::default(), false)
            .unwrap();
        assert!(tunnel.run(Some(7)));
        assert!(matches!(tunnel.status(), Status::Connected { .. }));
        tunnel.end(None);
    }

    #[test]
    fn connects_once_and_ends() {
        let tunnel = tunnel("");
        assert_eq!(tunnel.begin(), None);
        assert!(!tunnel.run(Some(7)));
        prepare(&tunnel, LINK).unwrap();
        assert_eq!(tunnel.status(), Status::Connecting);
        let busy = Err(Error::Engine(engines::Error::Busy));
        assert_eq!(prepare(&tunnel, LINK), busy);
        assert_eq!(tunnel.begin(), Some(generate::android_vpn(None)));
        assert!(tunnel.run(Some(7)));
        assert!(matches!(tunnel.status(), Status::Connected { .. }));
        assert_eq!(tunnel.begin(), None);
        assert_eq!(prepare(&tunnel, LINK), busy);
        tunnel.end(None);
        assert_eq!(tunnel.status(), Status::Idle);
        // A late report changes nothing.
        tunnel.end(Some(Error::Interface));
        assert_eq!(tunnel.status(), Status::Idle);
    }

    #[test]
    fn refusals_and_failed_starts_are_shown() {
        let tunnel = tunnel("");
        for error in [Error::Permission, Error::Interface] {
            prepare(&tunnel, LINK).unwrap();
            tunnel.end(Some(error));
            assert_eq!(tunnel.status(), Status::Failed(error));
            assert_eq!(tunnel.begin(), None);
        }
        LIBRARY.with(|l| l.code.store(3, SeqCst));
        prepare(&tunnel, LINK).unwrap();
        assert!(!tunnel.run(Some(7)));
        let failed = Status::Failed(engines::Error::Process.into());
        assert_eq!(tunnel.status(), failed);
    }

    #[test]
    fn cancellation_before_the_interface_starts_nothing() {
        let tunnel = tunnel("");
        prepare(&tunnel, LINK).unwrap();
        assert!(tunnel.cancel());
        assert_eq!(tunnel.status(), Status::Stopping);
        assert!(!tunnel.run(Some(7)));
        tunnel.end(None);
        assert_eq!(tunnel.status(), Status::Idle);
        assert!(!tunnel.cancel());
        assert_eq!(LIBRARY.with(|l| l.starts.load(SeqCst)), 0);
    }

    #[test]
    fn watch_returns_after_a_stop_and_reports_a_crash() {
        let tunnel = tunnel("");
        let library = LIBRARY.with(Arc::clone);
        for crash in [true, false] {
            prepare(&tunnel, LINK).unwrap();
            assert!(tunnel.run(Some(7)));
            std::thread::scope(|scope| {
                let watcher = scope.spawn(|| tunnel.watch(tunnel.session()));
                std::thread::sleep(Duration::from_millis(50));
                assert!(!watcher.is_finished());
                if crash {
                    lock(&library.sink).as_ref().unwrap()("stopped");
                } else {
                    tunnel.end(None);
                }
                watcher.join().unwrap();
            });
            let expected = if crash {
                Status::Failed(engines::Error::Exited.into())
            } else {
                Status::Idle
            };
            assert_eq!(tunnel.status(), expected);
        }
    }

    fn retrying(tunnel: &Tunnel<Arc<Library>>, proxy: bool) {
        let profile = bydlo_core::import::parse_link("socks://example.org:1234").unwrap();
        let options = AndroidOptions {
            proxy,
            ..Default::default()
        };
        tunnel
            .prepare(&profile, Routing::All, &options, true)
            .unwrap();
    }
    fn crash(tunnel: &Tunnel<Arc<Library>>) {
        let library = LIBRARY.with(Arc::clone);
        lock(&library.sink).as_ref().unwrap()("stopped");
        tunnel.watch(tunnel.session());
        assert!(lock(&library.sink).is_none());
    }

    #[test]
    fn device_requests_use_the_live_proxy_outbound() {
        for xray in [false, true] {
            let tunnel = tunnel("");
            let profile = bydlo_core::import::parse_link("socks://example.org:1234").unwrap();
            let options = AndroidOptions {
                disable_sing_box: xray,
                ..Default::default()
            };
            tunnel
                .prepare(&profile, Routing::All, &options, true)
                .unwrap();
            assert_eq!(tunnel.request_port(), None);
            assert!(tunnel.begin().is_some());
            assert!(tunnel.run(Some(7)));
            let port = tunnel.request_port().unwrap();
            let library = LIBRARY.with(Arc::clone);
            let doc: serde_json::Value = serde_json::from_str(&lock(&library.document)).unwrap();
            assert!(tunnel.request_proxy(port).is_some());
            assert!(tunnel.request_proxy(0).is_none());
            let entry = &doc["inbounds"][1];
            let key = if xray {
                &entry["settings"]["accounts"][0]["pass"]
            } else {
                &entry["users"][0]["password"]
            };
            assert_eq!(key.as_str().unwrap().len(), 32);
            assert_eq!(entry["listen"], "127.0.0.1");
            assert_eq!(entry[if xray { "port" } else { "listen_port" }], port);
            let rule = &doc[if xray { "routing" } else { "route" }]["rules"][0];
            assert_eq!(rule[if xray { "outboundTag" } else { "outbound" }], "proxy");
            crash(&tunnel);
            assert_eq!(tunnel.request_port(), None);
        }
    }

    #[test]
    fn retry_pins_the_new_address_from_the_original_named_plan() {
        let tunnel = tunnel("");
        let library = LIBRARY.with(Arc::clone);
        retrying(&tunnel, false);
        {
            let mut shared = lock(&tunnel.shared);
            let plan = Arc::get_mut(shared.plan.as_mut().unwrap()).unwrap();
            plan.bootstrap = Some("example.org".into());
            plan.config = Secret::new(r#"{"outbounds":[{"tag":"proxy","server":"example.org","tls":{},"transport":{"type":"ws"}}]}"#.into());
        }
        for ip in ["192.0.2.1", "192.0.2.2"] {
            assert!(tunnel.begin_with(|_| ip.parse().ok()).is_some());
            assert!(tunnel.run(Some(7)));
            let doc: serde_json::Value = serde_json::from_str(&lock(&library.document)).unwrap();
            let out = &doc["outbounds"][0];
            assert_eq!(out["server"], ip);
            assert_eq!(out["tls"]["server_name"], "example.org");
            assert_eq!(out["transport"]["headers"]["Host"], "example.org");
            crash(&tunnel);
            assert!(tunnel.retry(tunnel.session()).is_some());
        }
        tunnel.end(None);
    }

    #[test]
    fn retries_continue_through_a_long_outage_until_cancelled() {
        let tunnel = tunnel("");
        retrying(&tunnel, false);
        let interface = tunnel.begin();
        assert!(interface.is_some());
        for seconds in [2, 4, 8, 16, 32, 60, 60, 60] {
            assert_eq!(tunnel.begin(), interface);
            assert!(tunnel.run(Some(7)));
            crash(&tunnel);
            assert_eq!(
                tunnel.retry(tunnel.session()),
                Some(Duration::from_secs(seconds))
            );
            assert!(!tunnel.lost(tunnel.session()));
        }
        tunnel.end(None);
        assert!(tunnel.begin().is_none());
    }

    /// #925: without a network a restart often fails, and that is not the end.
    #[test]
    fn a_failed_restart_costs_one_attempt() {
        let tunnel = tunnel("");
        let library = LIBRARY.with(Arc::clone);
        for recovers in [true, false] {
            library.code.store(0, SeqCst);
            retrying(&tunnel, false);
            let session = tunnel.session();
            assert!(tunnel.run(Some(7)));
            crash(&tunnel);
            library.code.store(3, SeqCst);
            for seconds in [2, 4] {
                assert_eq!(tunnel.retry(session), Some(Duration::from_secs(seconds)));
                assert!(!tunnel.lost(session));
                assert!(tunnel.begin().is_some());
                assert!(!tunnel.run(Some(7)));
            }
            assert_eq!(tunnel.retry(session), Some(Duration::from_secs(8)));
            if recovers {
                library.code.store(0, SeqCst);
                assert!(tunnel.run(Some(7)));
                assert!(matches!(tunnel.status(), Status::Connected { .. }));
                tunnel.end(None);
                assert_eq!(tunnel.retry(session), None);
            } else {
                library.code.store(1, SeqCst);
                assert!(!tunnel.run(Some(7)));
                assert_eq!(tunnel.retry(session), None);
                assert!(tunnel.lost(session));
                assert_eq!(tunnel.begin(), None);
            }
        }
        // The user stops while a restart is failing.
        library.code.store(0, SeqCst);
        retrying(&tunnel, false);
        assert!(tunnel.run(Some(7)));
        crash(&tunnel);
        assert!(tunnel.retry(tunnel.session()).is_some());
        library.code.store(3, SeqCst);
        lock(&tunnel.shared).cancelled.store(true, SeqCst);
        assert!(!tunnel.run(Some(7)));
        assert_eq!(tunnel.retry(tunnel.session()), None);
    }

    #[test]
    fn a_stable_connection_restores_the_attempts() {
        let tunnel = tunnel("");
        retrying(&tunnel, false);
        let stable = Instant::now()
            .checked_sub(engines::RECONNECT_STABLE)
            .unwrap();
        for _ in 0..8 {
            assert!(tunnel.run(Some(7)));
            lock(&tunnel.shared).status = Status::Connected { since: stable };
            crash(&tunnel);
            let pause = tunnel.retry(tunnel.session());
            assert_eq!(pause, Some(engines::RECONNECT_DELAY));
        }
        tunnel.end(None);
    }

    #[test]
    fn no_attempt_without_the_setting_after_a_stop_or_a_refusal() {
        let tunnel = tunnel("");
        // The setting is off: the loss is still reported.
        prepare(&tunnel, LINK).unwrap();
        assert!(tunnel.run(Some(7)));
        crash(&tunnel);
        assert_eq!(tunnel.retry(tunnel.session()), None);
        assert!(tunnel.lost(tunnel.session()));
        // Disconnected by the user, or the permission was revoked (`end` as well).
        retrying(&tunnel, false);
        assert!(tunnel.run(Some(7)));
        tunnel.end(None);
        assert_eq!(tunnel.retry(tunnel.session()), None);
        assert!(!tunnel.lost(tunnel.session()));
        assert_eq!(tunnel.status(), Status::Idle);
        // The same during the pause before an attempt.
        retrying(&tunnel, false);
        assert!(tunnel.run(Some(7)));
        crash(&tunnel);
        assert!(tunnel.retry(tunnel.session()).is_some());
        tunnel.end(None);
        assert_eq!(tunnel.begin(), None);
        assert!(!tunnel.run(Some(7)) && !tunnel.lost(tunnel.session()));
        // A connection that never worked is a failed start, not a loss.
        LIBRARY.with(|l| l.code.store(3, SeqCst));
        retrying(&tunnel, false);
        assert!(!tunnel.run(Some(7)));
        assert_eq!(tunnel.retry(tunnel.session()), None);
        assert!(!tunnel.lost(tunnel.session()));
    }

    #[test]
    fn short_connections_do_not_reset_always_on_backoff() {
        let mut previous = 0;
        for expected in [5_000, 10_000, 20_000, 40_000, 60_000, 60_000] {
            previous = managed_retry_ms(previous, 100);
            assert_eq!(previous, expected);
        }
        assert_eq!(managed_retry_ms(previous, 59_999), 60_000);
        assert_eq!(managed_retry_ms(previous, 60_000), 5_000);
    }

    #[test]
    fn stale_observer_cannot_change_a_new_session() {
        let tunnel = tunnel("");
        retrying(&tunnel, false);
        let prior = tunnel.session();
        assert!(tunnel.run(Some(7)));
        crash(&tunnel);
        assert!(LIBRARY.with(|library| lock(&library.sink).is_none()));
        prepare(&tunnel, LINK).unwrap();
        assert_eq!(tunnel.retry(prior), None);
        assert!(!tunnel.run_in(prior, Some(7)));
        assert!(!tunnel.lost(prior));
        assert!(tunnel.begin().is_some());
        assert!(tunnel.run(Some(7)));
        tunnel.watch(prior);
        assert!(matches!(tunnel.status(), Status::Connected { .. }));
        tunnel.end(None);
    }

    #[test]
    fn stop_signals_blocked_start_and_rejects_late_success() {
        let tunnel = tunnel("");
        let library = LIBRARY.with(Arc::clone);
        library.block_start.store(true, SeqCst);
        prepare(&tunnel, LINK).unwrap();
        std::thread::scope(|scope| {
            let stopper = scope.spawn(|| {
                let deadline = Instant::now() + Duration::from_secs(5);
                while library.starts.load(SeqCst) == 0 {
                    assert!(Instant::now() < deadline);
                    std::thread::yield_now();
                }
                tunnel.end(None);
            });
            assert!(!tunnel.run(Some(7)));
            stopper.join().unwrap();
        });
        assert_eq!(tunnel.status(), Status::Idle);
        assert!(lock(&library.sink).is_none());
    }

    #[test]
    fn local_proxy_reconnects_until_it_is_stopped() {
        let tunnel = tunnel("");
        let library = LIBRARY.with(Arc::clone);
        retrying(&tunnel, true);
        std::thread::scope(|scope| {
            // The fake library belongs to this thread, so the proxy runs here. The other thread
            // always ends it, so a mistake fails the test instead of blocking it.
            let user = scope.spawn(|| {
                let started = |count| {
                    let deadline = Instant::now() + Duration::from_secs(10);
                    while library.starts.load(SeqCst) < count
                        || !matches!(tunnel.status(), Status::Connected { .. })
                    {
                        if Instant::now() > deadline {
                            return false;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    true
                };
                let reconnected = started(1) && {
                    lock(&library.sink).as_ref().unwrap()("stopped");
                    started(2)
                };
                tunnel.end(None);
                reconnected
            });
            let session = tunnel.unserved_proxy().unwrap();
            let mut shown = Vec::new();
            tunnel.serve_proxy(
                session,
                |delay| assert_eq!(delay, engines::RECONNECT_DELAY),
                |state| shown.push(state),
            );
            use ProxyState::{Connected, Reconnecting};
            assert_eq!(shown, [Connected, Reconnecting, Connected]);
            assert_eq!(tunnel.unserved_proxy(), None);
            assert!(user.join().unwrap());
        });
        assert_eq!(library.starts.load(SeqCst), 2);
        assert!(!tunnel.lost(tunnel.session()));
    }

    #[test]
    fn report_has_event_codes_but_no_server_key_or_raw_line() {
        let tunnel = tunnel("");
        prepare(&tunnel, LINK).unwrap();
        assert!(tunnel.run(Some(7)));
        let library = LIBRARY.with(Arc::clone);
        for line in [
            "ERROR dial tcp example.org:443: fake-secret",
            "WARN 192.0.2.1 /data/user/0/config.json",
            "stopped",
        ] {
            lock(&library.sink).as_ref().unwrap()(line);
        }
        tunnel.watch(tunnel.session());
        assert_eq!(tunnel.retry(tunnel.session()), None);
        let text = tunnel.report(true, false, true);
        assert!(text.starts_with(&format!("BYDLO {}\nos=", crate::VERSION)));
        assert!(text.contains("mode=tun mock=false safe_dev=true"));
        assert!(text.contains("last_error=Some(Engine(Exited))"));
        assert!(text.ends_with("events: Started Error Warning Stopped"));
        for engine in ["sing-box", "xray", "amneziawg"] {
            assert!(text.contains(&format!("engine.{engine}=")), "{text}");
        }
        assert!(!text.contains("unknown"), "{text}");
        for private in [
            "example.org",
            "fake-secret",
            "192.0.2.1",
            "/data/",
            "user",
            "dial",
        ] {
            assert!(!text.contains(private), "{private}");
        }
        // A later disconnection keeps the last error.
        prepare(&tunnel, LINK).unwrap();
        tunnel.end(None);
        let later = tunnel.report(true, false, true);
        assert!(later.contains("last_error=Some(Engine(Exited))"));
        assert!(later.contains("events: Started Error Warning Stopped"));
    }
}
