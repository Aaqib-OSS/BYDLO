//! One exclusive lease per network namespace. The journal and lock belong
//! to the actor making the change. Never consume a user journal as root.
use crate::{
    safety::{GuardedAction, SafetyPolicy},
    storage::{Store, atomic},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Resource {
    Proxy,
    Dns,
    Route,
    Tun,
}

#[derive(Default, Debug)]
pub struct Report {
    pub restored: Vec<Resource>,
    pub skipped: Vec<Resource>,
    pub retry: Vec<Resource>,
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("active session")]
    Active,
    #[error("cannot access recovery data")]
    Storage,
    #[error("invalid or unsupported journal")]
    Invalid,
    #[error("pending recovery")]
    Pending,
    #[error("operation unavailable")]
    Unavailable,
}

/// A backend owns its typed snapshots, including adapter/route identities.
/// A failed replace may have committed; the journal must survive that case.
pub trait Backend {
    type Snapshot: Serialize + DeserializeOwned + Eq;
    fn resource(value: &Self::Snapshot) -> Resource;
    fn capture(&self, target: &Self::Snapshot) -> io::Result<Self::Snapshot>;
    /// Return false on ownership mismatch. Compare again immediately before writing.
    fn replace(&mut self, expected: &Self::Snapshot, desired: &Self::Snapshot) -> io::Result<bool>;
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Change<T> {
    before: T,
    applied: T,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal<T> {
    version: u8,
    changes: Vec<Change<T>>,
}

#[allow(missing_debug_implementations)]
pub struct Lease<B: Backend> {
    _lock: fs::File,
    path: PathBuf,
    journal: Journal<B::Snapshot>,
    backend: B,
}

impl<B: Backend> Lease<B> {
    pub fn open(dir: &Path, backend: B) -> Result<Self, Error> {
        fs::create_dir_all(dir).map_err(|_| Error::Storage)?;
        let lock = fs::File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(dir.join("session.lock"))
            .map_err(|_| Error::Storage)?;
        lock.try_lock().map_err(|e| match e {
            fs::TryLockError::WouldBlock => Error::Active,
            _ => Error::Storage,
        })?;
        let path = dir.join("rollback.json");
        let journal: Journal<B::Snapshot> = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Journal {
                version: 1,
                changes: vec![],
            },
            Err(_) => return Err(Error::Storage),
        };
        if journal.version != 1
            || journal
                .changes
                .iter()
                .any(|c| B::resource(&c.before) != B::resource(&c.applied))
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            _lock: lock,
            path,
            journal,
            backend,
        })
    }
    /// Read-only liveness checks must not bypass the journal for mutations.
    pub fn backend(&self) -> &B {
        &self.backend
    }
    fn save(&self) -> Result<(), Error> {
        let bytes = serde_json::to_vec(&self.journal).map_err(|_| Error::Invalid)?;
        atomic(&self.path, &bytes).map_err(|_| Error::Storage)
    }

    /// The caller holds this lease until the engine and all mutations finish.
    /// No detached writes can race a replacement session.
    pub fn apply(&mut self, targets: Vec<B::Snapshot>) -> Result<(), Error> {
        if !self.journal.changes.is_empty() {
            return Err(Error::Pending);
        }
        for applied in targets {
            if let Err(error) = self.apply_one(applied) {
                self.restore()?;
                return Err(error);
            }
        }
        Ok(())
    }
    fn apply_one(&mut self, applied: B::Snapshot) -> Result<(), Error> {
        let before = self
            .backend
            .capture(&applied)
            .map_err(|_| Error::Unavailable)?;
        if before == applied {
            return Ok(());
        }
        if B::resource(&before) != B::resource(&applied) {
            return Err(Error::Invalid);
        }
        self.journal.changes.push(Change { before, applied });
        if let Err(e) = self.save() {
            self.journal.changes.pop();
            return Err(e);
        }
        let c = self.journal.changes.last().ok_or(Error::Invalid)?;
        match self.backend.replace(&c.before, &c.applied) {
            Ok(true) => Ok(()),
            Ok(false) => {
                self.journal.changes.pop();
                self.save()?;
                Err(Error::Unavailable)
            }
            Err(_) => Err(Error::Unavailable),
        }
    }

    /// Keep every applied change, for example a driver the user chose to install.
    /// Sessions never commit: their changes are always rolled back.
    pub fn commit(&mut self) -> Result<(), Error> {
        let changes = std::mem::take(&mut self.journal.changes);
        if let Err(error) = self.save() {
            self.journal.changes = changes;
            return Err(error);
        }
        Ok(())
    }

    pub fn restore(&mut self) -> Result<Report, Error> {
        let mut report = Report::default();
        for index in (0..self.journal.changes.len()).rev() {
            let c = &self.journal.changes[index];
            let resource = B::resource(&c.applied);
            match self.backend.replace(&c.applied, &c.before) {
                Ok(true) => report.restored.push(resource),
                Ok(false) => report.skipped.push(resource),
                Err(_) => {
                    report.retry.push(resource);
                    continue;
                }
            }
            let change = self.journal.changes.remove(index);
            if let Err(error) = self.save() {
                // Keep the on-disk entry pending in memory until a durable retry.
                self.journal.changes.insert(index, change);
                return Err(error);
            }
        }
        Ok(report)
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Proxy {
    flags: u32,
    server: String,
}
struct User;
impl User {
    #[cfg(windows)]
    fn current() -> io::Result<Proxy> {
        let (flags, server) = bydlo_platform::user_proxy::read()?;
        bydlo_platform::user_proxy::validate(flags, &server)?;
        Ok(Proxy { flags, server })
    }
    #[cfg(not(windows))]
    fn current() -> io::Result<Proxy> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
impl Backend for User {
    type Snapshot = Proxy;
    fn resource(_: &Proxy) -> Resource {
        Resource::Proxy
    }
    fn capture(&self, _: &Proxy) -> io::Result<Proxy> {
        Self::current()
    }
    fn replace(&mut self, expected: &Proxy, desired: &Proxy) -> io::Result<bool> {
        if Self::current()? != *expected {
            return Ok(false);
        }
        #[cfg(windows)]
        {
            bydlo_platform::user_proxy::write(desired.flags, &desired.server)?;
            Ok(true)
        }
        #[cfg(not(windows))]
        {
            let _ = desired;
            Err(io::ErrorKind::Unsupported.into())
        }
    }
}

pub(crate) struct ProxyLease(Lease<User>);
impl ProxyLease {
    pub(crate) fn open(policy: SafetyPolicy) -> Result<Self, Error> {
        for guard in [policy, SafetyPolicy::from_process()] {
            guard
                .ensure_allowed(GuardedAction::PrivilegedOperation)
                .map_err(|_| Error::Unavailable)?;
        }
        let store = Store::local().map_err(|_| Error::Storage)?;
        let lease = Lease::open(&store.directory().join("user-network"), User)?;
        if lease.journal.changes.len() > 1
            || lease.journal.changes.iter().any(|change| {
                let applied = &change.applied;
                applied.flags != 3
                    || applied
                        .server
                        .strip_prefix("127.0.0.1:")
                        .and_then(|port| port.parse::<std::num::NonZeroU16>().ok())
                        .is_none()
            })
        {
            return Err(Error::Invalid);
        }
        Ok(Self(lease))
    }
    pub(crate) fn enable(&mut self, port: std::num::NonZeroU16) -> Result<(), Error> {
        self.0.apply(vec![Proxy {
            flags: 3,
            server: format!("127.0.0.1:{port}"),
        }])
    }
    pub(crate) fn restore(&mut self) -> Result<Report, Error> {
        self.0.restore()
    }
}

/// Settings → Restore network. Never stop an active engine or reset the OS.
pub fn restore_network(policy: SafetyPolicy) -> Result<Report, Error> {
    let report = ProxyLease::open(policy)?.restore()?;
    #[cfg(any(windows, target_os = "linux"))]
    {
        use crate::engines::{Error as EngineError, helper};
        let mut report = report;
        match std::thread::Builder::new()
            .spawn(helper::restore)
            .ok()
            .and_then(|task| task.join().ok())
        {
            Some(Ok(true)) => report.restored.push(Resource::Tun),
            Some(Ok(false)) => (),
            Some(Err(EngineError::Busy)) => return Err(Error::Active),
            _ => report.retry.push(Resource::Tun),
        }
        Ok(report)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::{Resource::*, *};
    type Value = (Resource, u8);
    struct Fake {
        values: [u8; 4],
        fail: Option<Value>,
        deny_write: bool,
        path: PathBuf,
    }
    impl Fake {
        fn new(dir: &Path) -> Self {
            Self {
                values: [7, 8, 0, 0],
                fail: None,
                deny_write: false,
                path: dir.join("rollback.json"),
            }
        }
    }
    impl Backend for &mut Fake {
        type Snapshot = Value;
        fn resource(value: &Value) -> Resource {
            value.0
        }
        fn capture(&self, target: &Value) -> io::Result<Value> {
            Ok((target.0, self.values[target.0 as usize]))
        }
        fn replace(&mut self, expected: &Value, desired: &Value) -> io::Result<bool> {
            if self.capture(expected)? != *expected {
                return Ok(false);
            }
            let journal: Journal<Value> = serde_json::from_slice(&fs::read(&self.path)?)?;
            assert!(
                journal
                    .changes
                    .iter()
                    .any(|c| c.applied == *desired || c.applied == *expected)
            );
            if self.deny_write {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            self.values[desired.0 as usize] = desired.1;
            if self.fail == Some(*desired) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            Ok(true)
        }
    }

    #[test]
    fn restart_skips_newer_dns_restores_foreign_proxy_and_retries_only_pending() {
        let dir = tempfile::tempdir().unwrap();
        let mut os = Fake::new(dir.path());
        {
            let mut active = Lease::open(dir.path(), &mut os).unwrap();
            assert!(active.restore().unwrap().restored.is_empty());
            assert!(!active.path.exists());
            active
                .apply(vec![(Tun, 1), (Route, 1), (Dns, 1), (Proxy, 1)])
                .unwrap();
            assert!(matches!(
                Lease::open(dir.path(), &mut Fake::new(dir.path())),
                Err(Error::Active)
            ));
            // Abrupt loss of the actor, no shutdown callback.
        }
        os.values[Dns as usize] = 9;
        os.fail = Some((Route, 0));
        {
            let mut lease = Lease::open(dir.path(), &mut os).unwrap();
            assert!(matches!(lease.apply(vec![(Proxy, 2)]), Err(Error::Pending)));
            let report = lease.restore().unwrap();
            assert_eq!(report.restored, [Proxy, Tun]);
            assert_eq!(report.skipped, [Dns]);
            assert_eq!(report.retry, [Route]);
        }
        assert_eq!(os.values, [7, 9, 0, 0]);
        os.fail = None;
        let mut retry = Lease::open(dir.path(), &mut os).unwrap();
        assert_eq!(retry.restore().unwrap().skipped, [Route]);
        assert!(retry.restore().unwrap().restored.is_empty());
        assert!(retry.journal.changes.is_empty());
    }
    #[test]
    fn failed_restore_reopens_only_the_pending_write() {
        let dir = tempfile::tempdir().unwrap();
        let mut os = Fake::new(dir.path());
        {
            let mut active = Lease::open(dir.path(), &mut os).unwrap();
            active.apply(vec![(Proxy, 1)]).unwrap();
            active.backend.deny_write = true;
            assert_eq!(active.restore().unwrap().retry, [Proxy]);
        }
        assert_eq!(os.values[Proxy as usize], 1);
        os.deny_write = false;
        let mut next = Lease::open(dir.path(), &mut os).unwrap();
        assert_eq!(next.restore().unwrap().restored, [Proxy]);
        assert_eq!(next.backend.values[Proxy as usize], 7);
        assert!(next.restore().unwrap().restored.is_empty());
    }
    #[test]
    fn partial_commit_is_rolled_back_before_next_session() {
        let dir = tempfile::tempdir().unwrap();
        let mut os = Fake::new(dir.path());
        os.fail = Some((Dns, 1));
        let mut lease = Lease::open(dir.path(), &mut os).unwrap();
        assert!(lease.apply(vec![(Proxy, 1), (Dns, 1)]).is_err());
        assert_eq!(lease.backend.values, [7, 8, 0, 0]);
        lease.apply(vec![(Proxy, 2)]).unwrap();
        lease.backend.values[Proxy as usize] = 3;
        assert_eq!(lease.restore().unwrap().skipped, [Proxy]);
        assert_eq!(lease.backend.values, [3, 8, 0, 0]);
    }
    #[test]
    fn failed_journal_checkpoint_blocks_reuse_until_retry() {
        let dir = tempfile::tempdir().unwrap();
        let mut os = Fake::new(dir.path());
        let mut lease = Lease::open(dir.path(), &mut os).unwrap();
        lease.apply(vec![(Dns, 1)]).unwrap();
        // Force persist to fail after the backend has restored the old value.
        let path = std::mem::replace(&mut lease.path, dir.path().to_owned());
        assert!(matches!(lease.restore(), Err(Error::Storage)));
        assert!(matches!(lease.apply(vec![(Dns, 2)]), Err(Error::Pending)));
        lease.path = path;
        assert_eq!(lease.restore().unwrap().skipped, [Dns]);
        assert_eq!(lease.backend.values[Dns as usize], 8);
        assert!(lease.journal.changes.is_empty());
    }
    #[test]
    fn invalid_journal_is_preserved_and_mock_denied() {
        let dir = tempfile::tempdir().unwrap();
        let mut os = Fake::new(dir.path());
        fs::write(&os.path, b"bad").unwrap();
        assert!(matches!(
            Lease::open(dir.path(), &mut os),
            Err(Error::Invalid)
        ));
        assert_eq!(fs::read(&os.path).unwrap(), b"bad");
        assert!(matches!(
            restore_network(SafetyPolicy::default().with_saved_mock(true)),
            Err(Error::Unavailable)
        ));
    }
}
