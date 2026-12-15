//! Windows device sessions use one disposable, randomly named adapter per job.
//! Never change the configuration of an existing interface or kill a stored PID.
use bydlo_core::{generate, profile::Secret};
use crate::windows_awg::WindowsAwg;
use bydlo_helper::awg::Os as _;
use bydlo_helper::{
    awg::{self, Awg, Step},
    network::{Network, Platform},
};
use bydlo_ipc::{Config, Refusal, TunEngine};
use bydlo_runtime::{
    components::{Component, Engine},
    recovery::{Backend, Resource},
    safety::{GuardedAction, SafetyPolicy},
};
use process_wrap::std::{ChildWrapper, CommandWrap, CreationFlags, JobObject, KillOnDrop};
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    io::{self, Write},
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};

pub(super) fn open(policy: SafetyPolicy) -> io::Result<Network<Windows>> {
    policy
        .ensure_allowed(GuardedAction::PrivilegedOperation)
        .map_err(io::Error::other)?;
    let exe = std::env::current_exe()?;
    let root = std::env::var_os("ProgramFiles").ok_or(io::ErrorKind::NotFound)?;
    crate::install::ensure_protected_location(&exe, Path::new(&root))?;
    let dir = exe.parent().ok_or(io::ErrorKind::InvalidInput)?.to_owned();
    let state = dir.join("helper-state");
    // Only the protected installation tree, never BYDLO_DATA_DIR or the client's component cache.
    for path in [
        dir.as_path(),
        &state,
        &state.join("session.lock"),
        &state.join("rollback.json"),
        &dir.join("components"),
    ] {
        use std::os::windows::fs::MetadataExt;
        match path.symlink_metadata() {
            Ok(meta) if meta.file_attributes() & 0x400 != 0 => {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => (),
        }
    }
    let awg = Awg {
        os: WindowsAwg::new(dir.clone()),
    };
    Network::open(
        &state,
        Windows {
            dir,
            running: None,
            awg,
        },
        policy,
    )
    .map_err(io::Error::other)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Adapter {
    session: u64,
    up: bool,
    #[serde(skip)]
    config: RefCell<Option<Secret<String>>>,
}
impl PartialEq for Adapter {
    fn eq(&self, other: &Self) -> bool {
        self.session == other.session && self.up == other.up
    }
}
impl Eq for Adapter {}

/// One journal entry. Untagged so sing-box entries keep their original shape.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub(super) enum Change {
    SingBox(Adapter),
    Awg(Step),
}
struct Running {
    session: u64,
    child: Box<dyn ChildWrapper>,
    _files: tempfile::TempDir,
}
pub(super) struct Windows {
    dir: PathBuf,
    running: Option<Running>,
    awg: Awg<WindowsAwg>,
}

#[allow(unsafe_code)]
fn present(session: u64) -> io::Result<bool> {
    // Same adapter name as AmneziaWG sessions, so neither engine reuses the other's adapter.
    use windows_sys::Win32::{
        Foundation::{ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND, ERROR_SUCCESS},
        NetworkManagement::{IpHelper::ConvertInterfaceAliasToLuid, Ndis::NET_LUID_LH},
    };
    let alias: Vec<_> = awg::adapter(session)
        .encode_utf16()
        .chain([0])
        .collect();
    let mut luid = NET_LUID_LH::default();
    // SAFETY: alias is NUL terminated, luid is a valid out parameter. No mutation.
    match unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) } {
        ERROR_SUCCESS => Ok(true),
        ERROR_INVALID_PARAMETER | ERROR_NOT_FOUND => Ok(false),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}
impl Platform for Windows {
    fn alive(&self) -> bool {
        if self.awg.os.running() {
            return self.awg.alive();
        }
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::{
            Foundation::WAIT_TIMEOUT, System::Threading::WaitForSingleObject,
        };
        let Some(job) = self.running.as_ref() else {
            return false;
        };
        let Some(child) = job.child.try_inner_child() else {
            return false;
        };
        // SAFETY: the live child owns this handle, and a zero timeout never blocks.
        #[allow(unsafe_code)]
        let running = unsafe { WaitForSingleObject(child.as_raw_handle(), 0) } == WAIT_TIMEOUT;
        running && matches!(present(job.session), Ok(true))
    }
    fn plan(
        &self,
        engine: TunEngine,
        version: &str,
        config: &Config,
    ) -> Result<Vec<Change>, Refusal> {
        match engine {
            TunEngine::SingBox => (),
            TunEngine::AmneziaWg => {
                let steps = self.awg.plan(engine, version, config)?;
                return Ok(steps.into_iter().map(Change::Awg).collect());
            }
            _ => return Err(Refusal::Unsupported),
        }
        let component = Component::current(Engine::SingBox).map_err(|_| Refusal::Component)?;
        if version != component.version() {
            return Err(Refusal::VersionMismatch);
        }
        let session = getrandom::u64().map_err(|_| Refusal::Failed)?;
        let checked =
            generate::windows_tun(&config.0, session).map_err(|_| Refusal::InvalidConfig)?;
        Ok(vec![Change::SingBox(Adapter {
            session,
            up: true,
            config: RefCell::new(Some(checked)),
        })])
    }
}
impl Backend for Windows {
    type Snapshot = Change;
    fn resource(change: &Change) -> Resource {
        match change {
            Change::SingBox(_) => Resource::Tun,
            Change::Awg(step) => Awg::<WindowsAwg>::resource(step),
        }
    }
    fn capture(&self, target: &Change) -> io::Result<Change> {
        let target = match target {
            Change::SingBox(adapter) => adapter,
            Change::Awg(step) => {
                if self.running.is_some() {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                return self.awg.capture(step).map(Change::Awg);
            }
        };
        if self.running.is_some() || self.awg.os.running() || present(target.session)? {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(Change::SingBox(Adapter {
            session: target.session,
            up: false,
            config: RefCell::default(),
        }))
    }
    fn replace(&mut self, expected: &Change, desired: &Change) -> io::Result<bool> {
        match (expected, desired) {
            (Change::SingBox(expected), Change::SingBox(desired)) => {
                self.replace_sing_box(expected, desired)
            }
            (Change::Awg(expected), Change::Awg(desired)) => self.awg.replace(expected, desired),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}
impl Windows {
    fn replace_sing_box(&mut self, expected: &Adapter, desired: &Adapter) -> io::Result<bool> {
        SafetyPolicy::from_process()
            .ensure_allowed(GuardedAction::PrivilegedOperation)
            .map_err(io::Error::other)?;
        if expected.session != desired.session || expected.up == desired.up {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if desired.up {
            if self.running.is_some() || present(desired.session)? {
                return Ok(false);
            }
            let config = desired.config.take().ok_or(io::ErrorKind::InvalidData)?;
            self.start(desired.session, config)?;
            return Ok(true);
        }
        // Only a live handle proves ownership. After a service crash the kernel
        // closes the last job handle. Retain the journal while the adapter exists.
        if let Some(job) = self.running.as_mut() {
            if job.session != expected.session {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if job.child.try_wait()?.is_none() {
                job.child.start_kill()?;
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            while job.child.try_wait()?.is_none() {
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            self.running.take();
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        while present(expected.session)? {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        Ok(true)
    }
    fn start(&mut self, session: u64, config: Secret<String>) -> io::Result<()> {
        SafetyPolicy::from_process()
            .ensure_allowed(GuardedAction::StartEngine)
            .map_err(io::Error::other)?;
        let component = Component::current(Engine::SingBox).map_err(io::Error::other)?;
        // A fresh directory prevents reuse of an unverified extracted binary.
        let files = tempfile::tempdir_in(self.dir.join("helper-state"))?;
        let binary = component
            .install_offline(files.path(), &self.dir)
            .map_err(io::Error::other)?;
        let cwd = binary.path().parent().ok_or(io::ErrorKind::InvalidInput)?;
        let mut cmd = CommandWrap::with_new(binary.path(), |c| {
            c.args(["run", "-c", "stdin"])
                .current_dir(cwd)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
        });
        cmd.wrap(CreationFlags(0x08000000))
            .wrap(JobObject)
            .wrap(KillOnDrop);
        if present(session)? {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let mut child = cmd.spawn()?;
        let mut input = child.stdin().take().ok_or(io::ErrorKind::BrokenPipe)?;
        self.running = Some(Running {
            session,
            child,
            _files: files,
        });
        // Bound pipe writes even if the child dies or never reads its input.
        let writer = std::thread::Builder::new()
            .spawn(move || input.write_all(config.expose().as_bytes()))?;
        let deadline = Instant::now() + Duration::from_secs(6);
        let job = self.running.as_mut().ok_or(io::ErrorKind::NotFound)?;
        loop {
            if job.child.try_wait()?.is_some() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if writer.is_finished() && present(session)? {
                writer.join().map_err(|_| io::ErrorKind::BrokenPipe)??;
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn journal_never_contains_credentials_and_cannot_replay_a_start() {
        let p = bydlo_core::import::parse_link("https://user:fake-secret@example.org:443").unwrap();
        let config = generate::generate(
            Engine::SingBox,
            &p,
            generate::Mode::Tun,
            generate::Routing::All,
        )
        .unwrap();
        let request = Config(config.expose().clone());
        let version = generate::schema(Engine::SingBox).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let windows = Windows {
            dir: dir.path().into(),
            running: None,
            awg: Awg {
                os: WindowsAwg::new(dir.path().into()),
            },
        };
        assert!(matches!(
            windows.plan(TunEngine::Xray, &version, &request),
            Err(Refusal::Unsupported)
        ));
        assert!(matches!(
            windows.plan(TunEngine::SingBox, "wrong", &request),
            Err(Refusal::VersionMismatch)
        ));
        let plan = windows
            .plan(TunEngine::SingBox, &version, &request)
            .unwrap();
        let bytes = serde_json::to_string(&plan).unwrap();
        assert!(!bytes.contains("fake-secret"));
        // Journals written before AmneziaWG existed still parse as sing-box entries.
        let restored: Vec<Change> = serde_json::from_str(&bytes).unwrap();
        assert!(matches!(&restored[0], Change::SingBox(a) if a.config.borrow().is_none()));
        let step: Change =
            serde_json::from_str(r#"{"awg":"device","session":1,"up":true}"#).unwrap();
        assert!(matches!(step, Change::Awg(Step::Device { .. })));
    }
}
