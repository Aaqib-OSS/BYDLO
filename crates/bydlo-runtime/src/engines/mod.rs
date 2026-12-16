//! Lifecycle shared by desktop engines and Mock Mode.
//! Running means local readiness, never an assertion of Internet reachability.
mod desktop;
mod guardian;
mod reconnect;
pub use guardian::run_guardian;
pub use reconnect::run_connection;
#[cfg(test)]
mod tests;

use crate::network::counters::{CounterClient, Meter};
use crate::{
    components::{Binary, Component, Id, Package},
    safety::{EngineMode, GuardedAction, SafetyError, SafetyPolicy, ensure_process_allows},
};
use bydlo_core::{
    engine::Engine as Kind,
    generate::{self, Mode, Routing},
    openvpn,
    profile::{Credentials, ImportedProfile, Protocol, Secret},
    redaction::Event,
};
use std::{num::NonZeroU16, path::Path, time::Duration};
use thiserror::Error;
use tokio::{
    sync::{broadcast, oneshot, watch},
    task::JoinHandle,
    time::timeout,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Stopped,
    Starting,
    Running,
    Stopping,
    Failed(Error),
}

#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum Error {
    #[error(transparent)]
    Safety(#[from] SafetyError),
    #[error("engine already active")]
    Busy,
    #[error("install {0:?} or select a local executable")]
    Missing(Kind),
    #[error("incompatible engine version")]
    Version,
    #[error("unsupported profile or configuration")]
    Config(#[from] generate::Error),
    #[error("device mode requires the privileged helper")]
    HelperRequired,
    #[error("custom executables cannot run with elevated privileges")]
    CustomTun,
    #[error("system proxy unavailable or recovery pending")]
    Proxy,
    #[error("engine process failed")]
    Process,
    #[error("local proxy port is unavailable")]
    PortUnavailable,
    #[error("engine exited unexpectedly")]
    Exited,
    #[error("install the AmneziaWG component for the helper")]
    AmneziaWgMissing,
    #[error("device protocol is not available on this platform yet")]
    Unsupported,
    #[error("install the OpenVPN component for the helper")]
    OpenVpnMissing,
    #[error("install the OpenVPN DCO driver first")]
    DriverRequired,
    #[error("engine startup timed out")]
    StartTimeout,
    #[error("engine shutdown timed out")]
    StopTimeout,
}
/// User choices for one connection. None selects an installed compatible engine.
#[allow(missing_debug_implementations)]
pub struct Connection<'a> {
    pub data: &'a Path,
    pub profile: &'a ImportedProfile,
    pub mode: Mode,
    pub routing: Routing<'a>,
    pub selection: Option<(Kind, Option<&'a Path>)>,
}

/// Only a component ID and generated config may cross the privileged boundary (#558).
#[allow(missing_debug_implementations)]
pub struct TunRequest {
    pub engine: bydlo_ipc::TunEngine,
    pub version: String,
    pub config: Secret<String>,
}
fn tun_engine(kind: Kind) -> bydlo_ipc::TunEngine {
    match kind {
        Kind::SingBox => bydlo_ipc::TunEngine::SingBox,
        Kind::Xray => bydlo_ipc::TunEngine::Xray,
    }
}
impl Connection<'_> {
    /// OpenVPN always runs in device mode through the helper. The stored text is parsed
    /// again so a modified state file cannot reach the engine with extra directives.
    fn openvpn(&self) -> Result<TunRequest, Error> {
        let Credentials::OpenVpn(config) = &self.profile.credentials else {
            return Err(generate::Error::Credentials.into());
        };
        let config = openvpn::parse(config.expose())
            .map_err(|_| Error::Config(generate::Error::Protocol))?;
        if config.needs_credentials() {
            return Err(Error::Config(generate::Error::Credentials));
        }
        let package = Package::current(Id::OpenVpn).map_err(|_| Error::Unsupported)?;
        Ok(TunRequest {
            engine: bydlo_ipc::TunEngine::OpenVpn,
            version: package.version().to_owned(),
            config: config.render(),
        })
    }
    async fn amneziawg(&self, log: &crate::network::RequestLog) -> Result<TunRequest, Error> {
        let Credentials::AmneziaWg(text) = &self.profile.credentials else {
            return Err(generate::Error::Credentials.into());
        };
        let mut wg = bydlo_core::tunnel_import::wireguard(text.expose())
            .map_err(|_| generate::Error::Protocol)?;
        if !cfg!(windows) {
            return Err(Error::Unsupported);
        }
        let mut addresses = std::collections::HashMap::new();
        for peer in &wg.peers {
            let host = &peer.endpoint.0;
            if host.parse::<std::net::IpAddr>().is_err() && !addresses.contains_key(host.as_str()) {
                let ip = log.peer_ip(host).await.ok_or(Error::Process)?;
                addresses.insert(host.clone(), ip);
            }
        }
        let req = crate::amneziawg::request(&mut wg, |host| addresses.get(host).copied())
            .map_err(|_| generate::Error::Protocol)?;
        Ok(TunRequest {
            engine: bydlo_ipc::TunEngine::AmneziaWg,
            version: req.version,
            config: req.config,
        })
    }
    fn prepare(&self) -> Result<Plan, Error> {
        let mut error = Error::Missing(Kind::SingBox);
        let choices = match self.selection {
            Some(selected) => vec![selected],
            None => vec![(Kind::SingBox, None), (Kind::Xray, None)],
        };
        for (kind, custom) in choices {
            if matches!(self.mode, Mode::Tun) && custom.is_some() {
                return Err(Error::CustomTun);
            }
            let Ok(component) = Component::current(kind) else {
                error = Error::Missing(kind);
                continue;
            };
            let Ok(binary) = component.package().resolve(self.data, custom) else {
                if self.selection.is_some() {
                    error = Error::Missing(kind)
                }
                continue;
            };
            match generate::generate(kind, self.profile, self.mode, self.routing) {
                Ok(config) => {
                    return Ok(Plan {
                        binary,
                        component,
                        config,
                        mode: self.mode,
                    });
                }
                Err(e) => error = Error::Config(e),
            }
        }
        Err(error)
    }
}

struct Plan {
    binary: Binary,
    component: Component,
    config: Secret<String>,
    mode: Mode,
}

pub trait Engine: Send {
    fn state(&self) -> watch::Receiver<State>;
    fn logs(&self) -> broadcast::Receiver<Event>;
    fn start(
        &mut self,
        connection: &Connection<'_>,
    ) -> impl Future<Output = Result<(), Error>> + Send;
    fn stop(&mut self) -> impl Future<Output = Result<(), Error>> + Send;
}

#[derive(Debug)]
struct Streams {
    meter: watch::Sender<Meter>,
    state: watch::Sender<State>,
    logs: broadcast::Sender<Event>,
}
impl Default for Streams {
    fn default() -> Self {
        Self {
            meter: watch::channel(Meter::default()).0,
            state: watch::channel(State::Stopped).0,
            logs: broadcast::channel(128).0,
        }
    }
}
#[derive(Debug, Default)]
pub struct MockEngine {
    streams: Streams,
}
impl Engine for MockEngine {
    fn state(&self) -> watch::Receiver<State> {
        self.streams.state.subscribe()
    }
    fn logs(&self) -> broadcast::Receiver<Event> {
        self.streams.logs.subscribe()
    }
    async fn start(&mut self, _: &Connection<'_>) -> Result<(), Error> {
        if *self.streams.state.borrow() == State::Running {
            return Err(Error::Busy);
        }
        self.streams.state.send_replace(State::Starting);
        self.streams.meter.send_replace(Meter::running());
        self.streams.state.send_replace(State::Running);
        let _ = self.streams.logs.send(Event::Started);
        Ok(())
    }
    async fn stop(&mut self) -> Result<(), Error> {
        if self.streams.state.send_replace(State::Stopped) != State::Stopped {
            let _ = self.streams.logs.send(Event::Stopped);
        }
        Ok(())
    }
}

trait Process: Send + 'static {
    fn wait(&mut self) -> impl Future<Output = Result<(), Error>> + Send;
    fn stop_tree(&mut self) -> impl Future<Output = Result<(), Error>> + Send;
}
trait Runner: Send {
    type Child: Process;
    /// Only the IPC client may implement this in production. No path or argv crosses the boundary.
    fn launch_tun(
        &mut self,
        _request: TunRequest,
        _logs: broadcast::Sender<Event>,
    ) -> impl Future<Output = Result<Self::Child, Error>> + Send {
        std::future::ready(Err(Error::HelperRequired))
    }
    fn launch(
        &mut self,
        plan: Plan,
        logs: broadcast::Sender<Event>,
    ) -> impl Future<Output = Result<Self::Child, Error>> + Send;
}
// A cancelled start drops the pending process tree and must not leave the UI in Starting.
struct Starting(watch::Sender<State>);
impl Drop for Starting {
    fn drop(&mut self) {
        self.0.send_if_modified(|state| {
            if *state != State::Starting {
                return false;
            }
            *state = State::Stopped;
            true
        });
    }
}
#[derive(Debug)]
struct Active {
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<Result<(), Error>>,
}

#[derive(Debug)]
struct Supervisor<R> {
    runner: R,
    journal: crate::network::RequestLog,
    streams: Streams,
    policy: SafetyPolicy,
    start_limit: Duration,
    stop_limit: Duration,
    active: Option<Active>,
}
impl<R: Runner> Supervisor<R> {
    fn new(policy: SafetyPolicy, runner: R) -> Self {
        Self {
            runner,
            journal: Default::default(),
            policy,
            streams: Streams::default(),
            start_limit: Duration::from_secs(15),
            stop_limit: Duration::from_secs(5),
            active: None,
        }
    }
    async fn launch(&mut self, connection: &Connection<'_>) -> Result<(), Error> {
        self.policy.ensure_allowed(GuardedAction::StartEngine)?;
        let protocol = &connection.profile.profile.protocol;
        if matches!(connection.mode, Mode::Tun) || protocol.requires_device_mode() {
            self.policy
                .ensure_allowed(GuardedAction::PrivilegedOperation)?;
        }
        if protocol.requires_device_mode() {
            let logs = self.streams.logs.clone();
            let child = timeout(self.start_limit, async {
                let request = match protocol {
                    Protocol::OpenVpn => connection.openvpn()?,
                    Protocol::AmneziaWg => connection.amneziawg(&self.journal).await?,
                    _ => return Err(generate::Error::Protocol.into()),
                };
                self.runner.launch_tun(request, logs).await
            })
            .await
            .map_err(|_| Error::StartTimeout)??;
            return self.supervise(child, None);
        }
        let mut plan = connection.prepare()?;
        let meter = self.streams.meter.clone();
        let counters = if meter.receiver_count() > 0 && matches!(plan.mode, Mode::Proxy(_)) {
            CounterClient::prepare(self.policy, plan.component.engine(), &mut plan.config).await
        } else {
            None
        };
        let logs = self.streams.logs.clone();
        let child = timeout(self.start_limit, async {
            match plan.mode {
                Mode::Proxy(_) => self.runner.launch(plan, logs).await,
                Mode::Tun => {
                    self.runner
                        .launch_tun(
                            TunRequest {
                                engine: tun_engine(plan.component.engine()),
                                version: plan.component.package().version().to_owned(),
                                config: plan.config,
                            },
                            logs,
                        )
                        .await
                }
            }
        })
        .await
        .map_err(|_| Error::StartTimeout)??;
        self.supervise(child, counters)
    }
    fn supervise(
        &mut self,
        mut child: R::Child,
        counters: Option<CounterClient>,
    ) -> Result<(), Error> {
        let meter = self.streams.meter.clone();
        let (tx, rx) = oneshot::channel();
        let state = self.streams.state.clone();
        let logs = self.streams.logs.clone();
        let limit = self.stop_limit;
        meter.send_replace(Meter::running());
        state.send_replace(State::Running);
        let _ = logs.send(Event::Started);
        let task = tokio::spawn(async move {
            // The reader is cancelled with this engine, including restart and shutdown.
            let result = tokio::select! {
                _ = async {
                    if let Some(client) = counters { client.observe(meter).await; }
                    std::future::pending::<()>().await
                } => unreachable!(),
                _ = rx => {
                    state.send_replace(State::Stopping);
                    timeout(limit, child.stop_tree()).await.unwrap_or(Err(Error::StopTimeout))
                },
                exit = child.wait() => exit.and(Err(Error::Exited)),
            };
            drop(child);
            state.send_replace(match result {
                Ok(()) => State::Stopped,
                Err(e) => State::Failed(e),
            });
            let _ = logs.send(if result.is_ok() {
                Event::Stopped
            } else {
                Event::Error
            });
            result
        });
        self.active = Some(Active {
            shutdown: Some(tx),
            task,
        });
        Ok(())
    }
}
impl<R: Runner> Engine for Supervisor<R> {
    fn state(&self) -> watch::Receiver<State> {
        self.streams.state.subscribe()
    }
    fn logs(&self) -> broadcast::Receiver<Event> {
        self.streams.logs.subscribe()
    }
    async fn start(&mut self, connection: &Connection<'_>) -> Result<(), Error> {
        if self
            .active
            .as_ref()
            .is_some_and(|active| !active.task.is_finished())
        {
            return Err(Error::Busy);
        }
        self.active = None;
        self.streams.state.send_replace(State::Starting);
        let _starting = Starting(self.streams.state.clone());
        let result = self.launch(connection).await;
        if let Err(e) = result {
            self.streams.state.send_replace(State::Failed(e));
        }
        result
    }
    async fn stop(&mut self) -> Result<(), Error> {
        if let Some(active) = &mut self.active {
            if let Some(tx) = active.shutdown.take() {
                let _ = tx.send(());
            }
            // Keep the handle in place when the caller cancels an in-flight stop.
            let result = (&mut active.task).await;
            self.active = None;
            return match result {
                Ok(Err(Error::Exited)) => {
                    self.streams.state.send_replace(State::Stopped);
                    Ok(())
                }
                Ok(result) => result,
                Err(_) => {
                    self.streams
                        .state
                        .send_replace(State::Failed(Error::Process));
                    Err(Error::Process)
                }
            };
        }
        self.streams.state.send_replace(State::Stopped);
        Ok(())
    }
}

#[cfg(any(windows, target_os = "linux"))]
pub(crate) mod helper;

/// Explicit, consented OpenVPN DCO driver setup. The helper journals it and rolls back a
/// partial installation. Refused in Mock Mode, under the safety lock and off Windows.
pub fn install_openvpn_driver(policy: SafetyPolicy) -> Result<(), Error> {
    policy
        .with_process()
        .ensure_allowed(GuardedAction::PrivilegedOperation)?;
    #[cfg(windows)]
    {
        helper::install_driver()
    }
    #[cfg(not(windows))]
    {
        Err(Error::Unsupported)
    }
}

/// Session factory. Mock selection happens before resolving a component or reading a profile.
pub fn session(policy: SafetyPolicy) -> impl Engine {
    session_with_options(policy, false, Default::default()).0
}

/// System proxy requires the mixed HTTP/SOCKS listener on Windows and Linux.
pub(crate) fn session_with_options(
    policy: SafetyPolicy,
    system_proxy: bool,
    journal: crate::network::RequestLog,
) -> (impl Engine, watch::Receiver<Meter>) {
    let policy = policy.with_process();
    let engine = if policy.engine_mode() == EngineMode::Mock {
        Session::Mock(MockEngine::default())
    } else {
        let mut supervisor = Supervisor::new(
            policy,
            #[cfg(any(windows, target_os = "linux"))]
            helper::Host(guardian::Guardian { system_proxy }),
            #[cfg(not(any(windows, target_os = "linux")))]
            guardian::Guardian { system_proxy },
        );
        supervisor.journal = journal;
        Session::Desktop(supervisor)
    };
    let meter = match &engine {
        Session::Mock(m) => m.streams.meter.subscribe(),
        Session::Desktop(d) => d.streams.meter.subscribe(),
    };
    (engine, meter)
}
enum Session {
    Mock(MockEngine),
    #[cfg(any(windows, target_os = "linux"))]
    Desktop(Supervisor<helper::Host>),
    #[cfg(not(any(windows, target_os = "linux")))]
    Desktop(Supervisor<guardian::Guardian>),
}
impl Engine for Session {
    fn state(&self) -> watch::Receiver<State> {
        match self {
            Self::Mock(m) => m.state(),
            Self::Desktop(d) => d.state(),
        }
    }
    fn logs(&self) -> broadcast::Receiver<Event> {
        match self {
            Self::Mock(m) => m.logs(),
            Self::Desktop(d) => d.logs(),
        }
    }
    async fn start(&mut self, c: &Connection<'_>) -> Result<(), Error> {
        match self {
            Self::Mock(m) => m.start(c).await,
            Self::Desktop(d) => d.start(c).await,
        }
    }
    async fn stop(&mut self) -> Result<(), Error> {
        match self {
            Self::Mock(m) => m.stop().await,
            Self::Desktop(d) => d.stop().await,
        }
    }
}
