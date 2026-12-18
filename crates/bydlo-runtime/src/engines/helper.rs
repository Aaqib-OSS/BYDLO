//! Device mode owns a single authenticated helper connection until rollback.
//! Windows: the service's named pipe, checked against the service PID.
//! Linux: the root-owned Unix socket, checked with the peer's credentials.
use super::*;
use bydlo_ipc::{
    Activity, Config, PROTOCOL_VERSION, Request, Response, TunEngine, body_len, decode, encode,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) struct Host(pub(super) guardian::Guardian);
pub(super) enum Child {
    Proxy(Box<guardian::Remote>),
    Tun {
        stop: Option<oneshot::Sender<()>>,
        task: JoinHandle<Result<(), Error>>,
    },
}

#[cfg(windows)]
type Pipe = tokio::net::windows::named_pipe::NamedPipeClient;
#[cfg(any(target_os = "linux", target_os = "macos"))]
type Pipe = tokio::net::UnixStream;

/// None when the helper is not installed.
#[cfg(windows)]
#[allow(unsafe_code)]
async fn connect() -> Result<Option<Pipe>, Error> {
    use std::os::windows::io::AsRawHandle;
    use tokio::net::windows::named_pipe::ClientOptions;
    use windows_service::{
        service::ServiceAccess,
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    ensure_process_allows(GuardedAction::PrivilegedOperation)?;
    let scm = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|_| Error::HelperRequired)?;
    let service = match scm.open_service(bydlo_ipc::WINDOWS_SERVICE, ServiceAccess::QUERY_STATUS) {
        Ok(service) => service,
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => {
            return Ok(None);
        }
        Err(_) => return Err(Error::HelperRequired),
    };
    let pipe = ClientOptions::new()
        .open(bydlo_ipc::WINDOWS_PIPE)
        .map_err(|_| Error::HelperRequired)?;
    let mut pid = 0;
    // SAFETY: the connected pipe outlives the call and pid is a valid out parameter.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } == 0
        || pid == 0
        || service.query_status().ok().and_then(|s| s.process_id) != Some(pid)
    {
        return Err(Error::HelperRequired);
    }
    Ok(Some(pipe))
}

/// None when the helper is not installed. Only a root server is trusted: the socket
/// lives in root-owned `/run`, and the peer credentials must name UID 0.
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn connect() -> Result<Option<Pipe>, Error> {
    use bydlo_ipc::UNIX_SOCKET as SOCKET;
    ensure_process_allows(GuardedAction::PrivilegedOperation)?;
    match std::path::Path::new(SOCKET).symlink_metadata() {
        Ok(meta) => {
            use std::os::unix::fs::FileTypeExt;
            if !meta.file_type().is_socket() {
                return Err(Error::HelperRequired);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::HelperRequired),
    }
    let stream = Pipe::connect(SOCKET)
        .await
        .map_err(|_| Error::HelperRequired)?;
    if !stream.peer_cred().is_ok_and(|cred| cred.uid() == 0) {
        return Err(Error::HelperRequired);
    }
    Ok(Some(stream))
}

/// Engines the helper on this platform can run in device mode.
fn allowed(engine: TunEngine) -> bool {
    match engine {
        TunEngine::SingBox | TunEngine::Xray => true,
        TunEngine::OpenVpn => cfg!(any(windows, target_os = "linux")),
        TunEngine::AmneziaWg => cfg!(any(
            windows,
            target_os = "linux",
            all(target_os = "macos", target_arch = "aarch64")
        )),
    }
}
async fn exchange(pipe: &mut Pipe, req: Request) -> Result<Response, Error> {
    let frame = encode(&req).map_err(|_| Error::Process)?;
    pipe.write_all(&frame).await.map_err(|_| Error::Process)?;
    let mut len = [0; 4];
    pipe.read_exact(&mut len)
        .await
        .map_err(|_| Error::Process)?;
    let mut body = vec![0; body_len(len).map_err(|_| Error::Process)?];
    pipe.read_exact(&mut body)
        .await
        .map_err(|_| Error::Process)?;
    decode(&body).map_err(|_| Error::Process)
}
async fn handshake() -> Result<Option<Pipe>, Error> {
    let Some(mut pipe) = connect().await? else {
        return Ok(None);
    };
    let hello = exchange(
        &mut pipe,
        Request::Hello {
            protocol: PROTOCOL_VERSION,
        },
    )
    .await?;
    if !matches!(hello,Response::Hello{protocol:PROTOCOL_VERSION,version} if version==crate::VERSION)
    {
        return Err(Error::Version);
    }
    Ok(Some(pipe))
}

/// Wait until the newly registered service of this version answers. Runs on a blocking thread.
#[cfg(target_os = "linux")]
pub(crate) fn wait_ready() -> Result<(), Error> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::Process)?;
    rt.block_on(async {
        timeout(Duration::from_secs(10), async {
            while !matches!(handshake().await, Ok(Some(_))) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .map_err(|_| Error::StartTimeout)
    })
}

// Called by the synchronous settings action on a dedicated thread, including
// when the caller already runs inside an async runtime.
pub(crate) fn restore() -> Result<bool, Error> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::Process)?;
    rt.block_on(async {
        timeout(Duration::from_secs(5), async {
            let Some(mut pipe) = handshake().await? else {
                return Ok(false);
            };
            match exchange(&mut pipe, Request::Status {}).await? {
                Response::Status {
                    activity: Activity::Idle,
                } => Ok(false),
                Response::Status {
                    activity: Activity::Recovering,
                } => match exchange(&mut pipe, Request::RestoreNetwork {}).await? {
                    Response::Done => Ok(true),
                    Response::Refused {
                        reason: bydlo_ipc::Refusal::Busy,
                    } => Err(Error::Busy),
                    _ => Err(Error::Process),
                },
                Response::Status { .. } => Err(Error::Busy),
                _ => Err(Error::Process),
            }
        })
        .await
        .map_err(|_| Error::Process)?
    })
}
/// One consented driver setup on a dedicated thread, like [`restore`].
#[cfg(windows)]
pub(crate) fn install_driver() -> Result<(), Error> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::Process)?;
    rt.block_on(async {
        // Extraction, pnputil and tapctl are bounded by the helper; allow for all three.
        timeout(Duration::from_secs(240), async {
            let mut pipe = handshake().await?.ok_or(Error::HelperRequired)?;
            let request = Request::InstallDriver {
                engine: TunEngine::OpenVpn,
            };
            match exchange(&mut pipe, request).await? {
                Response::Done => Ok(()),
                Response::Refused {
                    reason: bydlo_ipc::Refusal::Busy,
                } => Err(Error::Busy),
                Response::Refused {
                    reason: bydlo_ipc::Refusal::Component,
                } => Err(Error::OpenVpnMissing),
                _ => Err(Error::Process),
            }
        })
        .await
        .map_err(|_| Error::Process)?
    })
}
/// Poll the helper while `active` holds and send `halt` on stop.
async fn monitor(
    mut pipe: Pipe,
    mut stop: oneshot::Receiver<()>,
    active: Activity,
    halt: fn() -> Request,
) -> Result<(), Error> {
    loop {
        // Finish each frame before sending another one, including during stop.
        let stopping = tokio::select! {
            _=&mut stop=>true,
            _=tokio::time::sleep(Duration::from_secs(2))=>false,
        };
        let request = if stopping { halt() } else { Request::Status {} };
        let response = timeout(Duration::from_secs(3), exchange(&mut pipe, request))
            .await
            .map_err(|_| Error::Process)??;
        match (stopping, response) {
            (true, Response::Done) => return Ok(()),
            (false, Response::Status { activity }) if activity == active => (),
            (
                false,
                Response::Status {
                    activity: Activity::Idle,
                },
            ) => return Ok(()),
            _ => return Err(Error::Process),
        }
    }
}
impl Runner for Host {
    type Child = Child;
    async fn launch(&mut self, plan: Plan, logs: broadcast::Sender<Event>) -> Result<Child, Error> {
        self.0
            .launch(plan, logs)
            .await
            .map(Box::new)
            .map(Child::Proxy)
    }
    async fn launch_tun(
        &mut self,
        request: TunRequest,
        _: broadcast::Sender<Event>,
    ) -> Result<Child, Error> {
        if !allowed(request.engine) {
            return Err(Error::HelperRequired);
        }
        let mut pipe = handshake().await?.ok_or(Error::HelperRequired)?;
        let start = Request::StartTun {
            engine: request.engine,
            version: request.version,
            config: Config(request.config.expose().clone()),
        };
        match exchange(&mut pipe, start).await? {
            Response::Done => (),
            Response::Refused {
                reason: bydlo_ipc::Refusal::Busy,
            } => return Err(Error::Busy),
            Response::Refused {
                reason: bydlo_ipc::Refusal::Component,
            } => {
                return Err(match request.engine {
                    TunEngine::OpenVpn => Error::OpenVpnMissing,
                    TunEngine::Xray => Error::Missing(Kind::Xray),
                    TunEngine::AmneziaWg => Error::AmneziaWgMissing,
                    TunEngine::SingBox => Error::Missing(Kind::SingBox),
                });
            }
            Response::Refused {
                reason: bydlo_ipc::Refusal::Driver,
            } => return Err(Error::DriverRequired),
            // The installed helper was built for another BYDLO release.
            Response::Refused {
                reason: bydlo_ipc::Refusal::VersionMismatch,
            } => return Err(Error::Version),
            _ => return Err(Error::Process),
        }
        let (stop, rx) = oneshot::channel();
        Ok(Child::Tun {
            stop: Some(stop),
            task: tokio::spawn(monitor(pipe, rx, Activity::Tun, || Request::StopTun {})),
        })
    }
}
impl Process for Child {
    async fn wait(&mut self) -> Result<(), Error> {
        match self {
            Child::Proxy(child) => child.wait().await,
            Child::Tun { task, .. } => task.await.map_err(|_| Error::Process)?,
        }
    }
    async fn stop_tree(&mut self) -> Result<(), Error> {
        match self {
            Child::Proxy(child) => child.stop_tree().await,
            Child::Tun { stop, task } => {
                if let Some(tx) = stop.take() {
                    let _ = tx.send(());
                }
                task.await.map_err(|_| Error::Process)?
            }
        }
    }
}

/// Keep the authenticated connection alive until the guardian releases it.
#[cfg(target_os = "macos")]
type ProxyMonitor = (oneshot::Sender<()>, JoinHandle<Result<(), Error>>);
#[cfg(target_os = "macos")]
#[derive(Default)]
pub(super) struct MacProxy(Option<ProxyMonitor>);

#[cfg(target_os = "macos")]
impl guardian::Network for MacProxy {
    async fn enable(&mut self, port: NonZeroU16) -> Result<(), Error> {
        let pipe = timeout(Duration::from_secs(5), async {
            let mut pipe = handshake().await?.ok_or(Error::HelperRequired)?;
            match exchange(&mut pipe, Request::StartProxy { port }).await? {
                Response::Done => Ok(pipe),
                Response::Refused {
                    reason: bydlo_ipc::Refusal::Busy,
                } => Err(Error::Busy),
                Response::Refused {
                    reason: bydlo_ipc::Refusal::Unsupported,
                } => Err(Error::ProxyUnsupported),
                _ => Err(Error::Proxy),
            }
        })
        .await
        .map_err(|_| Error::Proxy)??;
        let (stop, rx) = oneshot::channel();
        self.0 = Some((
            stop,
            tokio::spawn(monitor(pipe, rx, Activity::Proxy, || Request::StopProxy {})),
        ));
        Ok(())
    }

    async fn lost(&mut self) {
        if let Some((_, task)) = &mut self.0 {
            let _ = task.await;
            self.0 = None;
        }
    }

    async fn rollback(&mut self) -> Result<(), Error> {
        if let Some((stop, task)) = self.0.take() {
            let _ = stop.send(());
            task.await.map_err(|_| Error::Proxy)??;
        }
        Ok(())
    }
}

/// Zapret run by the helper. The helper stops it when this pipe closes,
/// so dropping the session without `stop` still ends interception.
#[cfg(any(windows, target_os = "linux"))]
#[allow(missing_debug_implementations)]
pub struct ZapretSession {
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<Result<(), Error>>,
}
#[cfg(any(windows, target_os = "linux"))]
impl ZapretSession {
    pub async fn start(settings: crate::zapret::Settings) -> Result<Self, Error> {
        ensure_process_allows(GuardedAction::StartEngine)?;
        let mut pipe = handshake().await?.ok_or(Error::HelperRequired)?;
        match exchange(&mut pipe, Request::StartZapret { settings }).await? {
            Response::Done => (),
            Response::Refused {
                reason: bydlo_ipc::Refusal::Busy,
            } => return Err(Error::Busy),
            Response::Refused {
                reason: bydlo_ipc::Refusal::Unsupported,
            } => return Err(Error::HelperRequired),
            _ => return Err(Error::Process),
        }
        let (stop, rx) = oneshot::channel();
        Ok(Self {
            stop: Some(stop),
            task: tokio::spawn(monitor(pipe, rx, Activity::Zapret, || {
                Request::StopZapret {}
            })),
        })
    }
    /// True once the helper reported an exit or the pipe broke.
    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
    pub async fn stop(mut self) -> Result<(), Error> {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        (&mut self.task).await.map_err(|_| Error::Process)?
    }
}
