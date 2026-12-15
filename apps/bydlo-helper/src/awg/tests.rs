use super::*;
use bydlo_runtime::recovery::Lease;
use std::collections::BTreeSet;

const PRIVATE: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const PUBLIC: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
const GATEWAY: &str = "192.168.1.1";
const FOREIGN: u64 = 7;

fn conf(allowed: &str) -> Config {
    Config(format!(
        "[Interface]\nPrivateKey={PRIVATE}\nAddress=10.8.0.2/32\nDNS=1.1.1.1\nJc=4\n\
         [Peer]\nPublicKey={PUBLIC}\nEndpoint=203.0.113.7:51820\nAllowedIPs={allowed}\n"
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fail {
    Start,
    Set,
    Configure,
}

/// In-memory system: one foreign adapter, a default route and a log of every mutation.
#[derive(Default)]
struct Fake {
    adapters: BTreeSet<String>,
    routes: BTreeSet<(IpAddr, IpAddr, u64)>,
    running: Option<String>,
    fail: Option<Fail>,
    log: Vec<String>,
    uapi: Vec<String>,
}
impl Fake {
    fn new() -> Self {
        let mut fake = Self::default();
        fake.adapters.insert("wg0".into());
        fake.routes.insert((
            "0.0.0.0".parse().unwrap(),
            GATEWAY.parse().unwrap(),
            FOREIGN,
        ));
        fake
    }
    fn key(route: &Bypass) -> (IpAddr, IpAddr, u64) {
        (route.destination, route.gateway, route.interface)
    }
    fn check(&self, step: Fail) -> io::Result<()> {
        if self.fail == Some(step) {
            return Err(io::ErrorKind::Other.into());
        }
        Ok(())
    }
}
impl Os for Fake {
    fn best_route(&self, destination: IpAddr) -> io::Result<Option<Bypass>> {
        Ok(Some(Bypass {
            destination,
            gateway: GATEWAY.parse().unwrap(),
            interface: FOREIGN,
        }))
    }
    fn route_present(&self, route: &Bypass) -> io::Result<bool> {
        Ok(self.routes.contains(&Self::key(route)))
    }
    fn add_route(&mut self, route: &Bypass) -> io::Result<()> {
        self.log.push(format!("add-route {}", route.destination));
        self.routes.insert(Self::key(route));
        Ok(())
    }
    fn delete_route(&mut self, route: &Bypass) -> io::Result<()> {
        self.log.push(format!("delete-route {}", route.destination));
        self.routes.remove(&Self::key(route));
        Ok(())
    }
    fn adapter_present(&self, name: &str) -> io::Result<bool> {
        Ok(self.adapters.contains(name))
    }
    fn start(&mut self, name: &str) -> io::Result<()> {
        self.log.push(format!("start {name}"));
        // The daemon creates its adapter before failing later steps.
        self.adapters.insert(name.into());
        self.running = Some(name.into());
        self.check(Fail::Start)
    }
    fn set(&mut self, name: &str, uapi: &Secret<String>) -> io::Result<()> {
        self.log.push(format!("set {name}"));
        self.uapi.push(uapi.expose().clone());
        self.check(Fail::Set)
    }
    fn configure(&mut self, name: &str, device: &AmneziaWg) -> io::Result<()> {
        self.log
            .push(format!("configure {name} {} routes", device.routes.len()));
        self.check(Fail::Configure)
    }
    fn stop(&mut self, name: &str) -> io::Result<()> {
        self.log.push(format!("stop {name}"));
        if self.running.as_deref() == Some(name) {
            self.running = None;
        }
        self.adapters.remove(name);
        Ok(())
    }
    fn running(&self) -> bool {
        self.running.is_some()
    }
    fn version(&self) -> Option<String> {
        Some("3.1.20261116".into())
    }
    fn session(&self) -> io::Result<u64> {
        Ok(0x42)
    }
}

fn open(dir: &std::path::Path, fake: Fake) -> Lease<Awg<Fake>> {
    Lease::open(dir, Awg { os: fake }).unwrap()
}

fn untouched_foreign_state(fake: &Fake) {
    assert!(fake.adapters.contains("wg0"));
    assert!(fake.routes.contains(&(
        "0.0.0.0".parse().unwrap(),
        GATEWAY.parse().unwrap(),
        FOREIGN
    )));
    for entry in &fake.log {
        let target = entry.split(' ').nth(1).unwrap();
        assert!(
            target.starts_with("BYDLO-") || target == "203.0.113.7",
            "{entry}"
        );
    }
}

#[test]
fn plan_checks_engine_version_and_config() {
    let awg = Awg { os: Fake::new() };
    let version = "3.1.20261116";
    let full = conf("0.0.0.0/0");
    assert!(matches!(
        awg.plan(TunEngine::SingBox, version, &full),
        Err(Refusal::Unsupported)
    ));
    assert!(matches!(
        awg.plan(TunEngine::AmneziaWg, "0", &full),
        Err(Refusal::VersionMismatch)
    ));
    for bad in [
        Config("private_key=00\n".into()),
        Config(full.0.replace("203.0.113.7", "vpn.example.org")),
    ] {
        assert!(matches!(
            awg.plan(TunEngine::AmneziaWg, version, &bad),
            Err(Refusal::InvalidConfig)
        ));
    }
    // A full tunnel needs a bypass route for the endpoint, a split tunnel that excludes it does not.
    let steps = awg.plan(TunEngine::AmneziaWg, version, &full).unwrap();
    assert!(matches!(
        steps.as_slice(),
        [Step::Bypass { .. }, Step::Device { .. }]
    ));
    let steps = awg
        .plan(TunEngine::AmneziaWg, version, &conf("10.0.0.0/8"))
        .unwrap();
    assert!(matches!(steps.as_slice(), [Step::Device { .. }]));
}

#[test]
fn journal_never_contains_private_keys() {
    let dir = tempfile::tempdir().unwrap();
    let mut fake = Fake::new();
    fake.fail = Some(Fail::Configure);
    let steps = steps(&fake, &conf("0.0.0.0/0"), 1).unwrap();
    let text = serde_json::to_string(&steps).unwrap();
    let hex = "01".repeat(32);
    assert!(!text.contains(PRIVATE) && !text.contains(&hex), "{text}");
    let restored: Vec<Step> = serde_json::from_str(&text).unwrap();
    assert!(matches!(&restored[1], Step::Device { plan, .. } if plan.borrow().is_none()));
    // The journal on disk, written before each change, never holds the key either.
    let mut lease = open(dir.path(), Fake::new());
    lease.apply(steps).unwrap();
    let journal = std::fs::read_to_string(dir.path().join("rollback.json")).unwrap();
    assert!(journal.contains("\"awg\":\"device\""));
    assert!(!journal.contains(PRIVATE) && !journal.contains(&hex));
    assert!(lease.backend().os.uapi[0].contains(&format!("private_key={hex}")));
}

#[test]
fn start_and_stop_leave_the_system_as_found() {
    let dir = tempfile::tempdir().unwrap();
    let mut lease = open(dir.path(), Fake::new());
    lease
        .apply(steps(&lease.backend().os, &conf("0.0.0.0/0"), 0x42).unwrap())
        .unwrap();
    let os = &lease.backend().os;
    assert!(os.running() && os.adapters.contains(&adapter(0x42)));
    assert_eq!(os.routes.len(), 2);
    let report = lease.restore().unwrap();
    assert_eq!(report.restored, [Resource::Tun, Resource::Route]);
    let os = &lease.backend().os;
    assert_eq!(
        os.log,
        [
            "add-route 203.0.113.7",
            "start BYDLO-0000000000000042",
            "set BYDLO-0000000000000042",
            "configure BYDLO-0000000000000042 2 routes",
            "stop BYDLO-0000000000000042",
            "delete-route 203.0.113.7",
        ]
    );
    assert!(!os.running() && os.adapters.len() == 1 && os.routes.len() == 1);
    untouched_foreign_state(os);
}

#[test]
fn partial_start_rolls_back() {
    for fail in [Fail::Start, Fail::Set, Fail::Configure] {
        let dir = tempfile::tempdir().unwrap();
        let mut fake = Fake::new();
        fake.fail = Some(fail);
        let mut lease = open(dir.path(), fake);
        let steps = steps(&lease.backend().os, &conf("0.0.0.0/0"), 0x42).unwrap();
        assert!(lease.apply(steps).is_err());
        let os = &lease.backend().os;
        assert!(!os.running(), "{fail:?}");
        assert_eq!(os.adapters, BTreeSet::from(["wg0".to_string()]), "{fail:?}");
        assert_eq!(os.routes.len(), 1, "{fail:?}");
        assert_eq!(os.log.last().unwrap(), "delete-route 203.0.113.7");
        untouched_foreign_state(os);
        // Nothing is left pending for the next helper start.
        drop(lease);
        let journal = std::fs::read_to_string(dir.path().join("rollback.json")).unwrap();
        assert!(journal.contains("\"changes\":[]"), "{journal}");
    }
}

#[test]
fn existing_route_and_adapter_are_not_ours() {
    let dir = tempfile::tempdir().unwrap();
    let mut fake = Fake::new();
    // Someone already routes the endpoint the same way: BYDLO must not delete it on rollback.
    fake.routes.insert((
        "203.0.113.7".parse().unwrap(),
        GATEWAY.parse().unwrap(),
        FOREIGN,
    ));
    let mut lease = open(dir.path(), fake);
    lease
        .apply(steps(&lease.backend().os, &conf("0.0.0.0/0"), 0x42).unwrap())
        .unwrap();
    lease.restore().unwrap();
    let os = &lease.backend().os;
    assert_eq!(os.routes.len(), 2);
    assert!(!os.log.iter().any(|l| l.contains("-route")));
    untouched_foreign_state(os);

    // An adapter with the session name that BYDLO did not create blocks the start.
    let dir = tempfile::tempdir().unwrap();
    let mut fake = Fake::new();
    fake.adapters.insert(adapter(0x42));
    let mut lease = open(dir.path(), fake);
    let steps = steps(&lease.backend().os, &conf("10.0.0.0/8"), 0x42).unwrap();
    assert!(lease.apply(steps).is_err());
    let os = &lease.backend().os;
    assert!(os.adapters.contains(&adapter(0x42)) && os.log.is_empty());
}
