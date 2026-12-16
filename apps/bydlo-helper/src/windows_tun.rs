//! Windows device sessions use one disposable, randomly named adapter per job.
//! Never change the configuration of an existing interface or kill a stored PID.
//! OpenVPN sessions use the dedicated adapter created by the explicit driver setup.
use crate::windows_awg::WindowsAwg;
use crate::windows_openvpn;
use bydlo_core::{generate, profile::Secret};
use bydlo_helper::awg::Os as _;
use bydlo_helper::{
    awg::{self, Awg, Step},
    network::{Network, Platform},
};
use bydlo_ipc::{Config, Refusal, TunEngine};
use bydlo_runtime::{
    components::{Id, Package},
    recovery::{Backend, Resource},
    safety::{GuardedAction, SafetyPolicy, ensure_process_allows},
};
use process_wrap::std::{ChildWrapper, CommandWrap};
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

/// What a journal entry owns. Entries written before OpenVPN support are sing-box.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Kind {
    #[default]
    SingBox,
    /// An OpenVPN process on the dedicated adapter.
    #[serde(rename = "openvpn")]
    OpenVpn,
    /// The dedicated OpenVPN DCO adapter itself, created by the explicit driver setup.
    #[serde(rename = "openvpn-adapter")]
    OpenVpnAdapter,
}
impl Kind {
    fn is_sing_box(&self) -> bool {
        *self == Self::SingBox
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Adapter {
    session: u64,
    up: bool,
    #[serde(default, skip_serializing_if = "Kind::is_sing_box")]
    kind: Kind,
    #[serde(skip)]
    config: RefCell<Option<Secret<String>>>,
}
impl PartialEq for Adapter {
    fn eq(&self, other: &Self) -> bool {
        self.session == other.session && self.up == other.up && self.kind == other.kind
    }
}
impl Eq for Adapter {}

/// One journal entry. Untagged so sing-box entries keep their original shape.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub(super) enum Change {
    /// sing-box or OpenVPN process, or the dedicated OpenVPN adapter.
    Adapter(Adapter),
    Awg(Step),
}
struct Running {
    session: u64,
    kind: Kind,
    child: Box<dyn ChildWrapper>,
    control: Option<std::net::TcpStream>,
    _files: tempfile::TempDir,
}
pub(super) struct Windows {
    dir: PathBuf,
    running: Option<Running>,
    awg: Awg<WindowsAwg>,
}

// Same adapter name as AmneziaWG sessions, so neither engine reuses the other's adapter.
fn present(session: u64) -> io::Result<bool> {
    exists(&awg::adapter(session))
}
#[allow(unsafe_code)]
fn exists(alias: &str) -> io::Result<bool> {
    use windows_sys::Win32::{
        Foundation::{ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND, ERROR_SUCCESS},
        NetworkManagement::{IpHelper::ConvertInterfaceAliasToLuid, Ndis::NET_LUID_LH},
    };
    let alias: Vec<_> = alias.encode_utf16().chain([0]).collect();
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
        running
            && match job.kind {
                Kind::OpenVpn => matches!(exists(windows_openvpn::ADAPTER), Ok(true)),
                _ => matches!(present(job.session), Ok(true)),
            }
    }
    fn plan_driver(engine: TunEngine) -> Result<Vec<Change>, Refusal> {
        if engine != TunEngine::OpenVpn {
            return Err(Refusal::Unsupported);
        }
        Ok(vec![Change::Adapter(Adapter {
            session: 0,
            up: true,
            kind: Kind::OpenVpnAdapter,
            config: RefCell::default(),
        })])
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
            TunEngine::OpenVpn => {
                let installed = exists(windows_openvpn::ADAPTER).map_err(|_| Refusal::Failed)?;
                let checked = windows_openvpn::plan(version, config, installed)?;
                return Ok(vec![Change::Adapter(Adapter {
                    session: getrandom::u64().map_err(|_| Refusal::Failed)?,
                    up: true,
                    kind: Kind::OpenVpn,
                    config: RefCell::new(Some(checked)),
                })]);
            }
            _ => return Err(Refusal::Unsupported),
        }
        let component = Package::current(Id::SingBox).map_err(|_| Refusal::Component)?;
        if version != component.version() {
            return Err(Refusal::VersionMismatch);
        }
        let session = getrandom::u64().map_err(|_| Refusal::Failed)?;
        let checked =
            generate::windows_tun(&config.0, session).map_err(|_| Refusal::InvalidConfig)?;
        Ok(vec![Change::Adapter(Adapter {
            session,
            up: true,
            kind: Kind::SingBox,
            config: RefCell::new(Some(checked)),
        })])
    }
}
impl Backend for Windows {
    type Snapshot = Change;
    fn resource(change: &Change) -> Resource {
        match change {
            Change::Adapter(_) => Resource::Tun,
            Change::Awg(step) => Awg::<WindowsAwg>::resource(step),
        }
    }
    fn capture(&self, target: &Change) -> io::Result<Change> {
        let target = match target {
            Change::Adapter(adapter) => adapter,
            Change::Awg(step) => {
                if self.running.is_some() {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                return self.awg.capture(step).map(Change::Awg);
            }
        };
        let busy = self.running.is_some() || self.awg.os.running();
        let up = match target.kind {
            // An existing adapter, ours or not, is kept as it is and never journaled.
            Kind::OpenVpnAdapter => exists(windows_openvpn::ADAPTER)?,
            Kind::OpenVpn if busy => return Err(io::ErrorKind::AlreadyExists.into()),
            Kind::OpenVpn => false,
            Kind::SingBox => {
                if busy || present(target.session)? {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                false
            }
        };
        Ok(Change::Adapter(Adapter {
            session: target.session,
            up,
            kind: target.kind,
            config: RefCell::default(),
        }))
    }
    fn replace(&mut self, expected: &Change, desired: &Change) -> io::Result<bool> {
        match (expected, desired) {
            (Change::Adapter(expected), Change::Adapter(desired)) => {
                self.replace_adapter(expected, desired)
            }
            (Change::Awg(expected), Change::Awg(desired)) => self.awg.replace(expected, desired),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}
impl Windows {
    fn replace_adapter(&mut self, expected: &Adapter, desired: &Adapter) -> io::Result<bool> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        if expected.session != desired.session
            || expected.kind != desired.kind
            || expected.up == desired.up
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if desired.kind == Kind::OpenVpnAdapter {
            if exists(windows_openvpn::ADAPTER)? != expected.up {
                return Ok(false);
            }
            if desired.up {
                windows_openvpn::install(&self.dir)?;
            } else {
                windows_openvpn::remove(&self.dir)?;
            }
            // A write was attempted. An unconfirmed result must remain journaled,
            // not be treated as an ownership mismatch before the write.
            if exists(windows_openvpn::ADAPTER)? != desired.up {
                return Err(io::Error::other("adapter change not confirmed"));
            }
            return Ok(true);
        }
        if desired.kind == Kind::OpenVpn && desired.up {
            if self.running.is_some() {
                return Ok(false);
            }
            let config = desired.config.take().ok_or(io::ErrorKind::InvalidData)?;
            let windows_openvpn::Session {
                child,
                files,
                control,
            } = windows_openvpn::start(&self.dir, config)?;
            self.running = Some(Running {
                session: desired.session,
                kind: Kind::OpenVpn,
                child,
                control: Some(control),
                _files: files,
            });
            return Ok(true);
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
                if let Some(mut control) = job.control.take() {
                    // Give OpenVPN time to restore its routes before the job fallback.
                    let _ = control.write_all(b"signal SIGTERM\n");
                    let until = Instant::now() + Duration::from_secs(1);
                    while Instant::now() < until && job.child.try_wait()?.is_none() {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                }
                if job.child.try_wait()?.is_none() {
                    job.child.start_kill()?;
                }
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
        if expected.kind == Kind::OpenVpn {
            // The dedicated adapter outlives sessions; the process tree is gone.
            return Ok(true);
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
        ensure_process_allows(GuardedAction::StartEngine)?;
        let component = Package::current(Id::SingBox).map_err(io::Error::other)?;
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
        crate::windows_process::hide(&mut cmd);
        if present(session)? {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let mut child = cmd.spawn()?;
        let mut input = child.stdin().take().ok_or(io::ErrorKind::BrokenPipe)?;
        self.running = Some(Running {
            session,
            kind: Kind::SingBox,
            child,
            control: None,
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
    use bydlo_runtime::components::Engine;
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
        let version = Engine::SingBox.schema();
        let dir = tempfile::tempdir().unwrap();
        let windows = Windows {
            dir: dir.path().into(),
            running: None,
            awg: Awg {
                os: WindowsAwg::new(dir.path().into()),
            },
        };
        assert!(matches!(
            windows.plan(TunEngine::Xray, version, &request),
            Err(Refusal::Unsupported)
        ));
        assert!(matches!(
            windows.plan(TunEngine::SingBox, "wrong", &request),
            Err(Refusal::VersionMismatch)
        ));
        let plan = windows.plan(TunEngine::SingBox, version, &request).unwrap();
        let bytes = serde_json::to_string(&plan).unwrap();
        assert!(!bytes.contains("fake-secret"));
        // Journals written before AmneziaWG existed still parse as sing-box entries.
        let restored: Vec<Change> = serde_json::from_str(&bytes).unwrap();
        assert!(matches!(
            &restored[0],
            Change::Adapter(a) if a.config.borrow().is_none() && a.kind == Kind::SingBox
        ));
        let step: Change =
            serde_json::from_str(r#"{"awg":"device","session":1,"up":true}"#).unwrap();
        assert!(matches!(step, Change::Awg(Step::Device { .. })));
        // Journals written before OpenVPN support stay readable as sing-box entries.
        let old: Change = serde_json::from_str(r#"{"session":7,"up":true}"#).unwrap();
        assert!(matches!(old, Change::Adapter(a) if a.kind == Kind::SingBox));
        assert!(serde_json::from_str::<Adapter>(r#"{"session":7,"up":true,"kind":"x"}"#).is_err());
    }
    #[test]
    fn openvpn_journal_entries_never_contain_keys_or_logins() {
        let version =
            bydlo_runtime::components::Package::current(bydlo_runtime::components::Id::OpenVpn)
                .unwrap()
                .version()
                .to_owned();
        let request = Config(
            "client\ndev tun\nremote vpn.example.org 1194\n<ca>\n-----BEGIN CERTIFICATE-----\n\
             YWJj\n-----END CERTIFICATE-----\n</ca>\n<auth-user-pass>\nalice\nfake-secret\n\
             </auth-user-pass>\n"
                .into(),
        );
        let checked = windows_openvpn::plan(&version, &request, true).unwrap();
        let entry = Adapter {
            session: 1,
            up: true,
            kind: Kind::OpenVpn,
            config: RefCell::new(Some(checked)),
        };
        let driver = Windows::plan_driver(TunEngine::OpenVpn).unwrap();
        assert!(matches!(&driver[0], Change::Adapter(a) if a.kind == Kind::OpenVpnAdapter));
        assert!(Windows::plan_driver(TunEngine::SingBox).is_err());
        let bytes = serde_json::to_string(&(entry, driver)).unwrap();
        assert!(
            !bytes.contains("fake-secret") && !bytes.contains("alice") && !bytes.contains("YWJj")
        );
        assert!(bytes.contains(r#""kind":"openvpn""#));
    }
}
