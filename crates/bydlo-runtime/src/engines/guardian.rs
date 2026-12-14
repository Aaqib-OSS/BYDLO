//! Unprivileged proxy session host. Only the desktop owns the write end of
//! stdin. EOF also works on forced termination, without PID polling or reuse.
use super::*;
use std::{
    ffi::OsString,
    io::{Read, Write},
    process::{ExitCode, Stdio},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::{Child, ChildStdin, Command},
};

use crate::recovery::ProxyLease;
pub(super) struct Guardian {
    pub(super) system_proxy: bool,
}
pub(super) struct Remote {
    owner: Option<ChildStdin>,
    child: Child,
    reader: JoinHandle<()>,
}
impl Drop for Remote {
    fn drop(&mut self) {
        self.owner.take();
        self.reader.abort();
    }
}

const EVENTS: [Event; 5] = [
    Event::Connected,
    Event::Disconnected,
    Event::Warning,
    Event::Error,
    Event::Redacted,
];
const MAX_CONFIG: usize = 32 * 1024 * 1024;
const READY: u8 = 0;
const VERSION_ERROR: u8 = 1;
const PORT_ERROR: u8 = 2;
const PROXY_ERROR: u8 = 3;
const BUSY: u8 = 4;
const CONFIRM: u8 = 5;

impl Runner for Guardian {
    type Child = Remote;
    async fn launch(
        &mut self,
        plan: Plan,
        logs: broadcast::Sender<Event>,
    ) -> Result<Remote, Error> {
        SafetyPolicy::from_process().ensure_allowed(GuardedAction::StartEngine)?;
        let Mode::Proxy(port) = plan.mode else {
            return Err(Error::HelperRequired);
        };
        if self.system_proxy && (!cfg!(windows) || plan.component.engine() != Kind::SingBox) {
            return Err(Error::Proxy);
        }
        let config = plan.config.expose().as_bytes();
        if config.len() > MAX_CONFIG {
            return Err(Error::Process);
        }
        let mut cmd = Command::new(std::env::current_exe().map_err(|_| Error::Process)?);
        #[cfg(unix)]
        cmd.process_group(0);
        #[cfg(windows)]
        cmd.creation_flags(0x08000000);
        // Do not kill the guardian on drop: it must outlive us to finish cleanup.
        let mut child = cmd
            .arg("--proxy-guardian")
            .arg(match plan.component.engine() {
                Kind::SingBox => "sing-box",
                Kind::Xray => "xray",
            })
            .arg(port.to_string())
            .arg(plan.binary.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Error::Process)?;
        let mut owner = child.stdin.take().ok_or(Error::Process)?;
        let mut output = child.stdout.take().ok_or(Error::Process)?;
        owner
            .write_u32(config.len() as u32)
            .await
            .map_err(|_| Error::Process)?;
        owner
            .write_u8(u8::from(self.system_proxy))
            .await
            .map_err(|_| Error::Process)?;
        owner.write_all(config).await.map_err(|_| Error::Process)?;
        let mut response = output.read_u8().await;
        if self.system_proxy && matches!(response, Ok(CONFIRM)) {
            // A cancelled start drops this pipe and cannot confirm a late launch.
            owner.write_u8(CONFIRM).await.map_err(|_| Error::Process)?;
            response = output.read_u8().await;
        }
        match response {
            Ok(READY) => (),
            Ok(VERSION_ERROR) => return Err(Error::Version),
            Ok(PORT_ERROR) => return Err(Error::PortUnavailable),
            Ok(PROXY_ERROR) => return Err(Error::Proxy),
            Ok(BUSY) => return Err(Error::Busy),
            _ => return Err(Error::Process),
        }
        let reader = tokio::spawn(async move {
            while let Ok(code) = output.read_u8().await {
                if let Some(event) = EVENTS.get(code as usize) {
                    let _ = logs.send(*event);
                }
            }
        });
        Ok(Remote {
            owner: Some(owner),
            child,
            reader,
        })
    }
}
impl Process for Remote {
    async fn wait(&mut self) -> Result<(), Error> {
        self.child
            .wait()
            .await
            .map_err(|_| Error::Process)
            .and_then(|status| {
                if status.success() {
                    Ok(())
                } else {
                    Err(Error::Process)
                }
            })
    }
    async fn stop_tree(&mut self) -> Result<(), Error> {
        self.owner.take();
        if self
            .child
            .wait()
            .await
            .map_err(|_| Error::Process)?
            .success()
        {
            Ok(())
        } else {
            Err(Error::Process)
        }
    }
}

fn read_plan(args: &[OsString], mut input: impl Read) -> Result<(Plan, bool), Error> {
    let [kind, port, path] = args else {
        return Err(Error::Process);
    };
    let kind = match kind.to_str() {
        Some("sing-box") => Kind::SingBox,
        Some("xray") => Kind::Xray,
        _ => return Err(Error::Process),
    };
    let port = port
        .to_str()
        .and_then(|p| p.parse().ok())
        .ok_or(Error::Process)?;
    let mut size = [0; 4];
    input.read_exact(&mut size).map_err(|_| Error::Process)?;
    let size = u32::from_be_bytes(size) as usize;
    if size > MAX_CONFIG || !Path::new(path).is_absolute() {
        return Err(Error::Process);
    }
    let mut proxy = [0];
    input.read_exact(&mut proxy).map_err(|_| Error::Process)?;
    if proxy[0] > 1 || (proxy[0] == 1 && (!cfg!(windows) || kind != Kind::SingBox)) {
        return Err(Error::Proxy);
    }
    let mut bytes = vec![0; size];
    input.read_exact(&mut bytes).map_err(|_| Error::Process)?;
    Ok((
        Plan {
            component: Component::current(kind).map_err(|_| Error::Missing(kind))?,
            binary: Binary::Custom(path.into()),
            mode: Mode::Proxy(port),
            config: Secret::new(String::from_utf8(bytes).map_err(|_| Error::Process)?),
        },
        proxy[0] == 1,
    ))
}

// The blocking reader must not keep the async runtime alive after engine exit.
fn owner_exit(confirm: Option<oneshot::Sender<()>>) -> oneshot::Receiver<()> {
    let (tx, rx) = oneshot::channel();
    std::thread::spawn(move || {
        if let Some(confirm) = confirm {
            let mut byte = [0];
            if std::io::stdin().read_exact(&mut byte).is_err()
                || byte[0] != CONFIRM
                || confirm.send(()).is_err()
            {
                return;
            }
        }
        let _ = std::io::stdin().read_exact(&mut [0]);
        let _ = tx.send(());
    });
    rx
}

pub(super) trait Network: Send {
    fn enable(&mut self, port: NonZeroU16) -> Result<(), Error>;
    fn rollback(&mut self) -> Result<(), Error>;
}
impl Network for ProxyLease {
    fn enable(&mut self, port: NonZeroU16) -> Result<(), Error> {
        ProxyLease::enable(self, port).map_err(|_| Error::Proxy)
    }
    fn rollback(&mut self) -> Result<(), Error> {
        let report = self.restore().map_err(|_| Error::Proxy)?;
        if report.retry.is_empty() {
            Ok(())
        } else {
            Err(Error::Proxy)
        }
    }
}

pub(super) async fn supervise<R: Runner>(
    runner: &mut R,
    plan: Plan,
    mut owner: oneshot::Receiver<()>,
    mut output: impl Write,
    mut network: Option<(&mut dyn Network, oneshot::Receiver<()>)>,
) -> Result<(), Error> {
    let Mode::Proxy(port) = plan.mode else {
        return Err(Error::HelperRequired);
    };
    let (logs, mut events) = broadcast::channel(128);
    let started = tokio::select! {
        biased;
        _ = &mut owner => return Ok(()),
        result = runner.launch(plan,logs) => result,
    };
    let mut child = match started {
        Ok(child) => child,
        Err(err) => {
            let code = match err {
                Error::Version => VERSION_ERROR,
                Error::PortUnavailable => PORT_ERROR,
                _ => 255,
            };
            let _ = output.write_all(&[code]);
            let _ = output.flush();
            return Err(err);
        }
    };
    if let Some((lease, confirm)) = network.as_mut() {
        if output
            .write_all(&[CONFIRM])
            .and_then(|()| output.flush())
            .is_err()
        {
            return child.stop_tree().await;
        }
        let confirmed = tokio::select! {
            biased;
            _ = &mut owner => false,
            _ = child.wait() => false,
            result = confirm => result.is_ok(),
        };
        if !confirmed || owner.try_recv() != Err(oneshot::error::TryRecvError::Empty) {
            return child.stop_tree().await;
        }
        if lease.enable(port).is_err() {
            let _ = lease.rollback();
            let _ = output.write_all(&[PROXY_ERROR]);
            let _ = output.flush();
            let _ = child.stop_tree().await;
            return Err(Error::Proxy);
        }
    }
    let ready = output.write_all(&[READY]).and_then(|()| output.flush());
    if ready.is_ok() {
        // A stalled log consumer must never block the owner/engine watches.
        std::thread::spawn(move || {
            loop {
                match events.blocking_recv() {
                    Ok(event) => {
                        if let Some(i) = EVENTS.iter().position(|e| *e == event)
                            && std::io::stdout()
                                .write_all(&[i as u8])
                                .and_then(|()| std::io::stdout().flush())
                                .is_err()
                        {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
        });
        tokio::select! {
            _ = owner => (),
            _ = child.wait() => (),
        }
    }
    let restored = network.map(|(lease, _)| lease.rollback()).transpose();
    timeout(Duration::from_secs(4), child.stop_tree())
        .await
        .map_err(|_| Error::StopTimeout)??;
    restored?;
    Ok(())
}

/// Private entry point of the desktop binary. Never handled by bydlo-helper.
#[doc(hidden)]
pub fn run_guardian(args: Vec<OsString>) -> ExitCode {
    if SafetyPolicy::from_process()
        .ensure_allowed(GuardedAction::StartEngine)
        .is_err()
    {
        return ExitCode::FAILURE;
    }
    let Ok((plan, system_proxy)) = read_plan(&args, std::io::stdin()) else {
        return ExitCode::FAILURE;
    };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return ExitCode::FAILURE;
    };
    let mut lease = match ProxyLease::open(SafetyPolicy::from_process()) {
        Ok(lease) => lease,
        Err(crate::recovery::Error::Active) => {
            let _ = std::io::stdout().write_all(&[BUSY]);
            return ExitCode::FAILURE;
        }
        _ => {
            let _ = std::io::stdout().write_all(&[PROXY_ERROR]);
            return ExitCode::FAILURE;
        }
    };
    if !matches!(lease.restore(),Ok(report) if report.retry.is_empty()) {
        let _ = std::io::stdout().write_all(&[PROXY_ERROR]);
        return ExitCode::FAILURE;
    }
    let (tx, rx) = oneshot::channel();
    if runtime
        .block_on(supervise(
            &mut desktop::Desktop,
            plan,
            owner_exit(system_proxy.then_some(tx)),
            std::io::stdout(),
            system_proxy.then_some((&mut lease, rx)),
        ))
        .is_ok()
    {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
