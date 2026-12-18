use bydlo_helper::network::Platform;
use bydlo_ipc::{Config, Refusal, TunEngine};
use bydlo_platform::mac_proxy::{Snapshot, Store};
use bydlo_runtime::recovery::{Backend, Resource};
use std::{io, num::NonZeroU16};

struct Host<S>(S);
impl<S: Store> Platform for Host<S> {
    fn plan(&self, _: TunEngine, _: &str, _: &Config) -> Result<Vec<Snapshot>, Refusal> {
        Err(Refusal::Unsupported)
    }
    fn proxy(&self, port: NonZeroU16) -> Result<Vec<Snapshot>, Refusal> {
        Snapshot::targets(&self.0, port).map_err(|_| Refusal::Failed)
    }
}
impl<S: Store> Backend for Host<S> {
    type Snapshot = Snapshot;
    fn resource(_: &Snapshot) -> Resource {
        Resource::Proxy
    }
    fn capture(&self, target: &Snapshot) -> io::Result<Snapshot> {
        target.capture(&self.0)
    }
    fn replace(&mut self, expected: &Snapshot, desired: &Snapshot) -> io::Result<bool> {
        expected.replace(&mut self.0, desired)
    }
}

#[cfg(target_os = "macos")]
const STATE_DIR: &str = "/private/var/db/bydlo-helper";

/// launchctl can terminate the daemon without running its destructors. Wait
/// for its exclusive lock and replay the same journal before removing the plist.
#[cfg(target_os = "macos")]
pub(crate) fn recover_after_bootout() -> io::Result<()> {
    use bydlo_helper::dispatch::Services;
    use bydlo_runtime::safety::SafetyPolicy;
    use std::{path::Path, time::Duration};
    if !Path::new(STATE_DIR).try_exists()? {
        return Ok(());
    }
    let policy = SafetyPolicy::from_process();
    for _ in 0..50 {
        match open(policy) {
            Ok(network) if network.activity() == bydlo_ipc::Activity::Idle => return Ok(()),
            Err(error) if error.downcast_ref::<Refusal>() == Some(&Refusal::Busy) => {
                std::thread::sleep(Duration::from_millis(100));
            }
            _ => return Err(io::Error::other("cannot recover the system proxy")),
        }
    }
    Err(io::ErrorKind::WouldBlock.into())
}

#[cfg(target_os = "macos")]
pub(crate) fn open(
    policy: bydlo_runtime::safety::SafetyPolicy,
) -> anyhow::Result<impl bydlo_helper::dispatch::Services + Send> {
    use bydlo_runtime::safety::GuardedAction;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, MetadataExt},
        path::Path,
    };
    policy.ensure_allowed(GuardedAction::PrivilegedOperation)?;
    let dir = Path::new(STATE_DIR);
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o077 != 0 {
        anyhow::bail!("unsafe helper state directory");
    }
    Ok(bydlo_helper::network::Network::open(
        dir,
        Host(bydlo_platform::mac_proxy::System),
        policy,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bydlo_helper::{
        dispatch::{Connection, Services},
        network::Network,
    };
    use bydlo_ipc::{Activity, PROTOCOL_VERSION, Request, Response};
    use bydlo_platform::mac_proxy::{Protocol, Settings};
    use bydlo_runtime::safety::SafetyPolicy;
    use std::{cell::RefCell, rc::Rc};

    #[derive(Clone, Default)]
    struct Fake {
        values: Rc<RefCell<[Settings; 2]>>,
        fail_https: bool,
    }

    impl Store for Fake {
        fn primary(&self) -> io::Result<String> {
            Ok("wifi-1".into())
        }
        fn read(&self, service: &str, protocol: Protocol) -> io::Result<Settings> {
            assert_eq!(service, "wifi-1");
            Ok(self.values.borrow()[protocol as usize].clone())
        }
        fn replace(
            &mut self,
            service: &str,
            protocol: Protocol,
            expected: &Settings,
            desired: &Settings,
        ) -> io::Result<bool> {
            if self.read(service, protocol)? != *expected {
                return Ok(false);
            }
            if self.fail_https && protocol == Protocol::Https {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            self.values.borrow_mut()[protocol as usize] = desired.clone();
            Ok(true)
        }
    }

    fn policy() -> SafetyPolicy {
        SafetyPolicy::from_sources(|_| None, std::iter::empty::<std::ffi::OsString>())
    }

    #[test]
    fn only_owner_disconnect_restores_and_preserves_newer_edits() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Fake::default();
        let old = Settings {
            enabled: Some(0),
            host: Some("old.lan".into()),
            port: Some(8080),
        };
        fake.values.borrow_mut()[1] = old.clone();
        let mut network = Network::open(dir.path(), Host(fake.clone()), policy()).unwrap();
        let mut owner = Connection::default();
        let mut other = Connection::default();
        for client in [&mut owner, &mut other] {
            client.handle(
                &policy(),
                &mut network,
                &Request::Hello {
                    protocol: PROTOCOL_VERSION,
                },
            );
        }
        let start = Request::StartProxy {
            port: NonZeroU16::new(2080).unwrap(),
        };
        assert_eq!(
            owner.handle(&policy(), &mut network, &start).0,
            Response::Done
        );
        for value in fake.values.borrow().iter() {
            assert_eq!(value.host.as_deref(), Some("127.0.0.1"));
            assert_eq!(value.port, Some(2080));
            assert_eq!(value.enabled, Some(1));
        }
        assert_eq!(network.restore_network(), Err(Refusal::Busy));
        assert_eq!(
            other
                .handle(&policy(), &mut network, &Request::StopProxy {})
                .0,
            Response::Refused {
                reason: Refusal::NotRunning
            }
        );
        other.disconnect(&mut network);
        assert_eq!(network.activity(), Activity::Proxy);
        fake.values.borrow_mut()[0].host = Some("new.lan".into());
        owner.disconnect(&mut network);
        assert_eq!(network.activity(), Activity::Idle);
        assert_eq!(fake.values.borrow()[0].host.as_deref(), Some("new.lan"));
        assert!(fake.values.borrow()[1] == old);
    }

    #[test]
    fn reopening_the_service_journal_restores_both_protocols() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Fake::default();
        let host = Host(fake.clone());
        {
            // Drop the raw lease without the normal Network cleanup.
            let targets = host.proxy(NonZeroU16::MIN).unwrap();
            let mut lease = bydlo_runtime::recovery::Lease::open(dir.path(), host).unwrap();
            lease.apply(targets).unwrap();
        }
        assert!(fake.values.borrow().iter().all(|v| v.enabled == Some(1)));
        let network = Network::open(dir.path(), Host(fake.clone()), policy()).unwrap();
        assert_eq!(network.activity(), Activity::Idle);
        assert!(
            fake.values
                .borrow()
                .iter()
                .all(|v| v == &Settings::default())
        );
    }

    #[test]
    fn second_write_failure_rolls_back_first_protocol() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Fake {
            fail_https: true,
            ..Fake::default()
        };
        let mut network = Network::open(dir.path(), Host(fake.clone()), policy()).unwrap();
        assert_eq!(network.start_proxy(NonZeroU16::MIN), Err(Refusal::Failed));
        assert_eq!(network.activity(), Activity::Idle);
        assert!(
            fake.values
                .borrow()
                .iter()
                .all(|v| v == &Settings::default())
        );
    }
}
