#[cfg(not(target_os = "android"))]
use crate::network::counters::Meter;
use crate::safety::SafetyError;
use bydlo_core::{
    engine::Engine as Kind,
    generate::{self, Mode, Routing},
    profile::ImportedProfile,
    redaction::Event,
};
use std::path::Path;
use thiserror::Error;
use tokio::sync::{broadcast, watch};

#[cfg(target_os = "android")]
pub mod library;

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
    #[error("{0:?} is missing from the release; reinstall BYDLO or select a local executable")]
    Missing(Kind),
    #[error("bundled {0:?} does not match the components lock file")]
    Integrity(Kind),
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
    #[error("incompatible system proxy settings")]
    ProxyUnsupported,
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
pub(super) struct Streams {
    #[cfg(not(target_os = "android"))]
    pub(super) meter: watch::Sender<Meter>,
    pub(super) state: watch::Sender<State>,
    pub(super) logs: broadcast::Sender<Event>,
}
impl Default for Streams {
    fn default() -> Self {
        Self {
            #[cfg(not(target_os = "android"))]
            meter: watch::channel(Meter::default()).0,
            state: watch::channel(State::Stopped).0,
            logs: broadcast::channel(128).0,
        }
    }
}
#[derive(Debug, Default)]
pub struct MockEngine {
    pub(super) streams: Streams,
}
impl Engine for MockEngine {
    fn state(&self) -> watch::Receiver<State> {
        self.streams.state.subscribe()
    }
    fn logs(&self) -> broadcast::Receiver<Event> {
        self.streams.logs.subscribe()
    }
    async fn start(&mut self, _: &Connection<'_>) -> Result<(), Error> {
        self.start_simulation()
    }
    async fn stop(&mut self) -> Result<(), Error> {
        self.stop_simulation();
        Ok(())
    }
}

impl MockEngine {
    /// A simulation needs neither credentials nor a fabricated connection profile.
    pub fn start_simulation(&mut self) -> Result<(), Error> {
        if *self.streams.state.borrow() == State::Running {
            return Err(Error::Busy);
        }
        self.streams.state.send_replace(State::Starting);
        #[cfg(not(target_os = "android"))]
        self.streams.meter.send_replace(Meter::running());
        self.streams.state.send_replace(State::Running);
        let _ = self.streams.logs.send(Event::Started);
        Ok(())
    }
    pub fn stop_simulation(&mut self) {
        if self.streams.state.send_replace(State::Stopped) != State::Stopped {
            let _ = self.streams.logs.send(Event::Stopped);
        }
    }
}
