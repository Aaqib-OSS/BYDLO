//! Device mode owns a single authenticated service pipe until rollback.
use super::*;
use bydlo_ipc::{
    Activity, Config, PROTOCOL_VERSION, Request, Response, TunEngine, body_len, decode, encode,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::{ClientOptions, NamedPipeClient},
};
use windows_service::{
    service::ServiceAccess,
    service_manager::{ServiceManager, ServiceManagerAccess},
};

pub(super) struct Host(pub(super) guardian::Guardian);
pub(super) enum Child {
    Proxy(Box<guardian::Remote>),
    Tun {
        stop: Option<oneshot::Sender<()>>,
        task: JoinHandle<Result<(), Error>>,
    },
}

#[allow(unsafe_code)]
fn connect() -> Result<Option<NamedPipeClient>, Error> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    SafetyPolicy::from_process().ensure_allowed(GuardedAction::PrivilegedOperation)?;
    let scm = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|_| Error::HelperRequired)?;
    let service = match scm.open_service("BYDLOHelper", ServiceAccess::QUERY_STATUS) {
        Ok(service) => service,
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => {
            return Ok(None);
        }
        Err(_) => return Err(Error::HelperRequired),
    };
    let pipe = ClientOptions::new()
        .open(r"\\.\pipe\bydlo-helper")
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
async fn exchange(pipe: &mut NamedPipeClient, req: Request) -> Result<Response, Error> {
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
async fn handshake() -> Result<Option<NamedPipeClient>, Error> {
    let Some(mut pipe) = connect()? else {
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
/// Poll the helper while `active` holds and send `halt` on stop.
async fn monitor(
    mut pipe: NamedPipeClient,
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
        if request.engine != Kind::SingBox {
            return Err(Error::HelperRequired);
        }
        let mut pipe = handshake().await?.ok_or(Error::HelperRequired)?;
        let start = Request::StartTun {
            engine: TunEngine::SingBox,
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
            } => return Err(Error::Missing(Kind::SingBox)),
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

/// Zapret run by the helper. The helper stops it when this pipe closes,
/// so dropping the session without `stop` still ends interception.
#[allow(missing_debug_implementations)]
pub struct ZapretSession {
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<Result<(), Error>>,
}
impl ZapretSession {
    pub async fn start(settings: crate::zapret::Settings) -> Result<Self, Error> {
        SafetyPolicy::from_process().ensure_allowed(GuardedAction::StartEngine)?;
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
