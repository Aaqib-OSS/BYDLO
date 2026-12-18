//! A utun and its interface routes live exactly as long as the engine fd.
//! DNS lives on a temporary SystemConfiguration session. Journal their common
//! owner before spawn. Never delete routes by destination or signal a saved PID.
use bydlo_core::profile::Secret;
use bydlo_helper::network::Platform;
use bydlo_ipc::{Config, Refusal, TunEngine};
use bydlo_runtime::recovery::{
    Backend, Resource,
    mac_proxy::{Snapshot, Store},
};
use serde::{Deserialize, Serialize};
use std::{cell::RefCell, io, num::NonZeroU16};

pub(super) trait Driver {
    fn prepare(&self, engine: TunEngine, version: &str, config: &Config)
    -> Result<Device, Refusal>;
    fn start(&mut self, device: &Device, config: Secret<String>) -> io::Result<()>;
    fn stop(&mut self, id: u64) -> io::Result<()>;
    fn healthy(&self) -> bool;
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Device {
    id: u64,
    engine: TunEngine,
    link: String,
    uplink: String,
    up: bool,
    #[serde(skip)]
    input: RefCell<Option<Secret<String>>>,
}
impl Device {
    fn down(&self) -> Self {
        Self {
            id: self.id,
            engine: self.engine,
            link: self.link.clone(),
            uplink: self.uplink.clone(),
            up: false,
            input: RefCell::default(),
        }
    }
}
impl PartialEq for Device {
    fn eq(&self, b: &Self) -> bool {
        (self.id, self.engine, &self.link, &self.uplink, self.up)
            == (b.id, b.engine, &b.link, &b.uplink, b.up)
    }
}
impl Eq for Device {}

// Preserve the untagged proxy snapshots written by older helpers.
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub(super) enum Change {
    Device(Device),
    Proxy(Snapshot),
}
pub(super) struct Mac<S, D>(pub(super) S, pub(super) D);
impl<S: Store, D: Driver> Platform for Mac<S, D> {
    fn alive(&self) -> bool {
        self.1.healthy()
    }
    fn plan(
        &self,
        engine: TunEngine,
        version: &str,
        config: &Config,
    ) -> Result<Vec<Change>, Refusal> {
        Ok(vec![Change::Device(
            self.1.prepare(engine, version, config)?,
        )])
    }
    fn proxy(&self, port: NonZeroU16) -> Result<Vec<Change>, Refusal> {
        Snapshot::targets(&self.0, port)
            .map(|v| v.into_iter().map(Change::Proxy).collect())
            .map_err(|e| {
                if e.kind() == io::ErrorKind::Unsupported {
                    Refusal::Unsupported
                } else {
                    Refusal::Failed
                }
            })
    }
}
impl<S: Store, D: Driver> Backend for Mac<S, D> {
    type Snapshot = Change;
    fn resource(c: &Change) -> Resource {
        match c {
            Change::Proxy(_) => Resource::Proxy,
            Change::Device(_) => Resource::Tun,
        }
    }
    fn capture(&self, c: &Change) -> io::Result<Change> {
        match c {
            Change::Proxy(p) => p.capture(&self.0).map(Change::Proxy),
            Change::Device(d) => Ok(Change::Device(d.down())),
        }
    }
    fn replace(&mut self, a: &Change, b: &Change) -> io::Result<bool> {
        match (a, b) {
            (Change::Proxy(x), Change::Proxy(y)) => x.replace(&mut self.0, y),
            (Change::Device(x), Change::Device(y)) if x.up != y.up && x.down() == y.down() => {
                if y.up {
                    self.1
                        .start(y, y.input.take().ok_or(io::ErrorKind::InvalidInput)?)?;
                } else {
                    self.1.stop(y.id)?;
                }
                Ok(true)
            }
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

#[cfg(target_os = "macos")]
mod darwin;
#[cfg(target_os = "macos")]
pub(super) use darwin::Darwin;

use std::net::IpAddr;
struct Net {
    routes: Vec<(IpAddr, u8)>,
    dns: Vec<IpAddr>,
    exclude: Vec<IpAddr>,
}

// Never replace an existing default. Split prefixes around pinned peer addresses,
// so a peer stays reachable through the original gateway without host routes.
impl Net {
    fn prefixes(&self) -> io::Result<Vec<(IpAddr, u8)>> {
        let mut pending = self.routes.clone();
        let mut result = Vec::new();
        while let Some((addr, n)) = pending.pop() {
            let width = if addr.is_ipv4() { 32 } else { 128 };
            if n > width || pending.len() + result.len() > 1024 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let bits = |ip| match ip {
                IpAddr::V4(v) => u128::from(u32::from(v)),
                IpAddr::V6(v) => u128::from(v),
            };
            let mask = u128::MAX.checked_shl(u32::from(width - n)).unwrap_or(0);
            let base = bits(addr) & mask;
            let ip = |v: u128| {
                if width == 32 {
                    IpAddr::V4((v as u32).into())
                } else {
                    IpAddr::V6(v.into())
                }
            };
            if n == 0
                || self
                    .exclude
                    .iter()
                    .any(|a| a.is_ipv4() == addr.is_ipv4() && bits(*a) & mask == base)
            {
                if n < width {
                    pending.push((ip(base), n + 1));
                    pending.push((ip(base | (1u128 << (width - n - 1))), n + 1));
                }
            } else {
                result.push((ip(base), n));
            }
        }
        result.sort_unstable();
        result.dedup();
        Ok(result)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use bydlo_helper::{dispatch::Services, network::Network};
    use bydlo_runtime::{
        recovery::{
            Lease,
            mac_proxy::{Protocol, Settings},
        },
        safety::SafetyPolicy,
    };
    use std::{cell::Cell, rc::Rc};
    #[derive(Default, Clone)]
    pub(crate) struct FakeDriver {
        stage: Rc<Cell<usize>>,
        fail: usize,
        dead: Rc<Cell<bool>>,
    }
    impl Driver for FakeDriver {
        fn prepare(&self, engine: TunEngine, _: &str, c: &Config) -> Result<Device, Refusal> {
            Ok(Device {
                id: 12,
                engine,
                link: "utun7".into(),
                uplink: "en0".into(),
                up: true,
                input: RefCell::new(Some(Secret::new(c.0.clone()))),
            })
        }
        fn start(&mut self, _: &Device, input: Secret<String>) -> io::Result<()> {
            assert_eq!(input.expose(), "test-private");
            for i in 1..=4 {
                self.stage.set(i);
                if self.fail == i {
                    return Err(io::ErrorKind::Interrupted.into());
                }
            }
            Ok(())
        }
        fn stop(&mut self, id: u64) -> io::Result<()> {
            assert_eq!(id, 12);
            self.stage.set(0);
            Ok(())
        }
        fn healthy(&self) -> bool {
            self.stage.get() == 4 && !self.dead.get()
        }
    }
    struct NoProxy;
    impl Store for NoProxy {
        fn primary(&self) -> io::Result<String> {
            panic!()
        }
        fn read(&self, _: &str, _: Protocol) -> io::Result<Settings> {
            panic!()
        }
        fn replace(
            &mut self,
            _: &str,
            _: Protocol,
            _: &Settings,
            _: &Settings,
        ) -> io::Result<bool> {
            panic!()
        }
    }
    fn policy() -> SafetyPolicy {
        SafetyPolicy::from_sources(|_| None, std::iter::empty::<std::ffi::OsString>())
    }
    #[test]
    fn rollback_including_partial_start_and_dead_child() {
        for engine in [TunEngine::SingBox, TunEngine::Xray, TunEngine::AmneziaWg] {
            for fail in 0..=4 {
                let dir = tempfile::tempdir().unwrap();
                let driver = FakeDriver {
                    fail,
                    ..Default::default()
                };
                let mut n =
                    Network::open(dir.path(), Mac(NoProxy, driver.clone()), policy()).unwrap();
                let result = n.start_tun(engine, "test", &Config("test-private".into()));
                if fail == 0 {
                    result.unwrap();
                    assert!(n.alive());
                    assert_eq!(n.start_proxy(NonZeroU16::MIN), Err(Refusal::Busy));
                    driver.dead.set(true);
                    assert!(!n.alive());
                    n.stop_tun().unwrap();
                } else {
                    assert!(result.is_err());
                }
                n.restore_network().unwrap();
                assert_eq!(driver.stage.get(), 0);
            }
        }
    }
    #[test]
    fn restart_replays_only_resource_identity() {
        let dir = tempfile::tempdir().unwrap();
        let d = FakeDriver::default();
        let host = Mac(NoProxy, d.clone());
        let plan = host
            .plan(TunEngine::Xray, "test", &Config("test-private".into()))
            .unwrap();
        let mut lease = Lease::open(dir.path(), host).unwrap();
        lease.apply(plan).unwrap();
        drop(lease);
        assert!(
            !std::fs::read_to_string(dir.path().join("rollback.json"))
                .unwrap()
                .contains("test-private")
        );
        let _network = Network::open(dir.path(), Mac(NoProxy, d.clone()), policy()).unwrap();
        assert_eq!(d.stage.get(), 0);
    }
    #[test]
    fn no_replacement_of_default_or_route_to_peer() {
        let mut net = Net {
            dns: vec![],
            routes: vec![(IpAddr::from([0; 4]), 0), (IpAddr::from([0u16; 8]), 0)],
            exclude: vec![],
        };
        assert!(net.dns.is_empty());
        assert_eq!(net.prefixes().unwrap().len(), 4);
        net.exclude.push(IpAddr::from([192, 0, 2, 1]));
        let p = net.prefixes().unwrap();
        assert_eq!(p.len(), 34);
        assert!(p.contains(&(IpAddr::from([192, 0, 2, 0]), 32)));
        assert!(!p.contains(&(net.exclude[0], 32)));
    }
}
