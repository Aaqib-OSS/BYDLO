//! Time of a TCP connection to every server, only after a click (#770). It does not prove that
//! the protocol works, and servers that listen on UDP cannot be measured this way at all.
use crate::{
    network::{Purpose, RequestLog},
    profiles::Profiles,
    safety::{EngineMode, SafetyPolicy},
};
use bydlo_core::profile::{Profile, Protocol};
use std::{
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

const WORKERS: usize = 16;
/// Name lookup and connection together.
const LIMIT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Latency {
    Millis(u32),
    NoAnswer,
    /// No resolver slot or worker was available.
    NotChecked,
    /// The server listens on UDP or the profile does not name a TCP port.
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// Row of the profile list and its result.
    Row(usize, Latency),
    /// Every row is done or the check was cancelled.
    Finished,
}

/// Stops the check. Connections already started end within the time limit.
#[derive(Debug, Clone, Default)]
pub struct Cancel(Arc<AtomicBool>);
impl Cancel {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
    fn cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// Owned only by the window callback. Workers hold a token, never the owner.
#[derive(Debug, Default)]
pub struct WindowCheck(std::cell::RefCell<Cancel>);

impl WindowCheck {
    pub fn cancel(&self) {
        self.0.borrow().cancel();
    }

    pub fn begin(&self) -> Cancel {
        let next = Cancel::default();
        self.0.replace(next.clone()).cancel();
        next
    }
}

impl Drop for WindowCheck {
    fn drop(&mut self) {
        self.0.get_mut().cancel();
    }
}

trait Dial: Send + Sync + 'static {
    /// Time of the connection alone, without the name lookup.
    fn dial(&self, host: &str, port: u16, family: Family) -> Result<Duration, Latency>;
}

struct Tcp(RequestLog, Cancel, &'static tokio::sync::Semaphore);
impl Dial for Tcp {
    fn dial(&self, host: &str, port: u16, family: Family) -> Result<Duration, Latency> {
        let deadline = Instant::now() + LIMIT;
        let addresses =
            resolve(self.2, host.to_owned(), port, family).ok_or(Latency::NotChecked)?;
        self.0.record(Purpose::Latency, host);
        try_addresses(&addresses, deadline, &self.1, |address, share| {
            TcpStream::connect_timeout(address, share).is_ok()
        })
        .ok_or(Latency::NoAnswer)
    }
}

fn try_addresses(
    addresses: &[SocketAddr],
    deadline: Instant,
    cancel: &Cancel,
    mut connect: impl FnMut(&SocketAddr, Duration) -> bool,
) -> Option<Duration> {
    for (i, address) in addresses.iter().enumerate() {
        if cancel.cancelled() {
            return None;
        }
        // An unreachable IPv6 address must leave time for the IPv4 one.
        let left = deadline.saturating_duration_since(Instant::now());
        let share = left / (addresses.len() - i) as u32;
        if share.is_zero() {
            return None;
        }
        let start = Instant::now();
        if connect(address, share) {
            return Some(start.elapsed());
        }
    }
    None
}

// Keep resolver preference and order within each family, even when the other
// family only appears after the attempt limit.
fn candidates(list: &[SocketAddr]) -> Vec<SocketAddr> {
    let Some(first) = list.first() else {
        return Vec::new();
    };
    let mut a = list.iter().filter(|addr| addr.is_ipv4() == first.is_ipv4());
    let mut b = list.iter().filter(|addr| addr.is_ipv4() != first.is_ipv4());
    (0..4)
        .filter_map(|i| {
            if i % 2 == 0 {
                a.next().or_else(|| b.next())
            } else {
                b.next().or_else(|| a.next())
            }
        })
        .copied()
        .collect()
}

/// More than there are workers: a lookup that outlives its time limit keeps its slot, and the
/// other servers still need theirs.
const LOOKUPS: usize = WORKERS * 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    Any,
    V4,
    V6,
}
impl Family {
    fn accepts(self, addr: &SocketAddr) -> bool {
        match self {
            Self::Any => true,
            Self::V4 => addr.is_ipv4(),
            Self::V6 => addr.is_ipv6(),
        }
    }
}
static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(LOOKUPS);

fn resolve(
    slots: &'static tokio::sync::Semaphore,
    host: String,
    port: u16,
    family: Family,
) -> Option<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        let address = SocketAddr::new(ip, port);
        return Some(if family.accepts(&address) {
            vec![address]
        } else {
            Vec::new()
        });
    }
    bounded_lookup(slots, LIMIT, move || {
        (host.as_str(), port)
            .to_socket_addrs()
            .map(|list| match family {
                Family::Any => candidates(list.as_slice()),
                _ => list.filter(|a| family.accepts(a)).take(4).collect(),
            })
            .unwrap_or_default()
    })
}

// Keep the permit until the resolver returns, including after the caller times out.
fn bounded_lookup(
    slots: &'static tokio::sync::Semaphore,
    limit: Duration,
    resolve: impl FnOnce() -> Vec<SocketAddr> + Send + 'static,
) -> Option<Vec<SocketAddr>> {
    let permit = slots.try_acquire().ok()?;
    let (send, receive) = mpsc::channel();
    std::thread::Builder::new()
        .name("latency-lookup".into())
        .spawn(move || {
            let found = resolve();
            drop(permit);
            let _ = send.send(found);
        })
        .ok()?;
    // None means no resolver was started. A timeout is a real attempt.
    Some(receive.recv_timeout(limit).unwrap_or_default())
}

/// Mock Mode opens no connections.
struct Simulated;
impl Dial for Simulated {
    fn dial(&self, _: &str, _: u16, _: Family) -> Result<Duration, Latency> {
        Ok(Duration::from_millis(42))
    }
}

fn tcp_port(profile: &Profile) -> Option<(u16, Family)> {
    let udp = match &profile.protocol {
        // The servers of the user's own JSON are part of its secret.
        Protocol::Custom { .. } => return None,
        Protocol::Hysteria2 | Protocol::Tuic | Protocol::AmneziaWg => true,
        Protocol::OpenVpn => {
            return Some((
                profile.port.get(),
                match profile.transport.as_deref()? {
                    "tcp-client" => Family::Any,
                    "tcp4-client" => Family::V4,
                    "tcp6-client" => Family::V6,
                    _ => return None,
                },
            ));
        }
        Protocol::Vless | Protocol::Vmess { .. } | Protocol::Trojan => matches!(
            profile.transport.as_deref(),
            Some("kcp" | "mkcp" | "quic" | "hysteria")
        ),
        Protocol::Socks | Protocol::Http | Protocol::Shadowsocks { .. } => false,
    };
    (!udp).then_some((profile.port.get(), Family::Any))
}

impl Profiles {
    /// Measure every server in the background. `report` runs on worker threads. False when
    /// this mode allows no connections.
    pub fn check_latency(
        &self,
        policy: SafetyPolicy,
        log: RequestLog,
        cancel: Cancel,
        report: impl Fn(Progress) + Send + Sync + 'static,
    ) -> bool {
        let policy = policy.with_process();
        if policy.engine_mode() == EngineMode::Mock {
            self.measure(Simulated, cancel, report)
        } else if policy.is_safe_dev() {
            false
        } else {
            self.measure(Tcp(log, cancel.clone(), &SLOTS), cancel, report)
        }
    }

    fn measure(
        &self,
        dial: impl Dial,
        stop: Cancel,
        report: impl Fn(Progress) + Send + Sync + 'static,
    ) -> bool {
        let targets: Vec<_> = self
            .items()
            .map(|item| (item.profile.host.clone(), tcp_port(&item.profile)))
            .collect();
        std::thread::Builder::new()
            .name("latency".into())
            .spawn(move || {
                let next = AtomicUsize::new(0);
                let work = || {
                    while !stop.cancelled() {
                        let row = next.fetch_add(1, Ordering::Relaxed);
                        let Some((host, port)) = targets.get(row) else {
                            break;
                        };
                        let result = match port {
                            None => Latency::Unsupported,
                            Some((port, family)) => dial
                                .dial(host, *port, *family)
                                .map(|t| Latency::Millis(t.as_millis().clamp(1, 9999) as u32))
                                .unwrap_or_else(|error| error),
                        };
                        report(Progress::Row(row, result));
                    }
                };
                std::thread::scope(|scope| {
                    for _ in 1..WORKERS.min(targets.len()) {
                        // This thread works too, so a refused thread only makes the check slower.
                        let _ = std::thread::Builder::new().spawn_scoped(scope, work);
                    }
                    work();
                });
                report(Progress::Finished);
            })
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn address_attempts_alternate_and_stay_bounded() {
        let v4 = |n| SocketAddr::from(([192, 0, 2, n], 443));
        let v6 = |n| SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, n], 443));
        for (a, b) in [
            ([v4(1), v4(2), v4(3), v4(4)], [v6(1), v6(2)]),
            ([v6(1), v6(2), v6(3), v6(4)], [v4(1), v4(2)]),
        ] {
            let mixed = candidates(&[a.as_slice(), &b].concat());
            assert_eq!(mixed, [a[0], b[0], a[1], b[1]]);
            let single = candidates(&[a, a].concat());
            assert_eq!(single, a);
            for addresses in [mixed, single] {
                let mut tried = Vec::new();
                let result = try_addresses(
                    &addresses,
                    Instant::now() + LIMIT,
                    &Cancel::default(),
                    |addr, timeout| {
                        assert!(timeout <= LIMIT);
                        tried.push(*addr);
                        *addr == b[0]
                    },
                );
                if addresses.contains(&b[0]) {
                    assert!(result.is_some());
                    assert_eq!(tried, [a[0], b[0]]);
                } else {
                    assert!(result.is_none());
                    assert_eq!(tried, a);
                }
            }
        }
    }

    #[test]
    fn closing_the_window_cancels_the_last_round() {
        let owner = WindowCheck::default();
        let first = owner.begin();
        let second = owner.begin();
        assert!(first.cancelled());
        assert!(!second.cancelled());
        drop(owner);
        assert!(second.cancelled());
    }

    #[test]
    fn a_timed_out_lookup_still_occupies_its_slot() {
        static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
        let (release, wait) = mpsc::channel();
        let (done, finished) = mpsc::channel();
        assert!(
            bounded_lookup(&SLOTS, Duration::ZERO, move || {
                let _ = wait.recv();
                let _ = done.send(());
                Vec::new()
            })
            .is_some_and(|v| v.is_empty())
        );
        assert_eq!(SLOTS.available_permits(), 0);
        assert!(bounded_lookup(&SLOTS, LIMIT, Vec::new).is_none());
        release.send(()).unwrap();
        finished.recv_timeout(LIMIT).unwrap();
    }

    #[test]
    fn an_address_needs_no_lookup_slot() {
        static NONE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(0);
        for ip in ["192.0.2.1", "2001:db8::1"] {
            let address = SocketAddr::new(ip.parse().unwrap(), 443);
            assert_eq!(
                resolve(&NONE, ip.into(), 443, Family::Any),
                Some(vec![address])
            );
        }
        assert_eq!(
            resolve(&NONE, "192.0.2.1".into(), 443, Family::V6),
            Some(vec![])
        );
        assert_eq!(
            resolve(&NONE, "2001:db8::1".into(), 443, Family::V4),
            Some(vec![])
        );
        assert_eq!(
            run(
                &profiles("socks://server.example:443"),
                Tcp(RequestLog::default(), Cancel::default(), &NONE)
            ),
            [(0, Latency::NotChecked)]
        );
        // Without a slot a name is refused before anything asks the system.
        assert_eq!(
            resolve(&NONE, "server.example".into(), 443, Family::Any),
            None
        );
    }

    /// Never opens a connection.
    #[derive(Default)]
    struct Fake {
        busy: AtomicUsize,
        most: Arc<AtomicUsize>,
        dialled: Arc<Mutex<Vec<String>>>,
    }
    impl Dial for Fake {
        fn dial(&self, host: &str, _: u16, _: Family) -> Result<Duration, Latency> {
            let busy = self.busy.fetch_add(1, Ordering::SeqCst) + 1;
            self.most.fetch_max(busy, Ordering::SeqCst);
            self.dialled.lock().unwrap().push(host.to_owned());
            std::thread::sleep(Duration::from_millis(1));
            self.busy.fetch_sub(1, Ordering::SeqCst);
            (host != "dead.example")
                .then_some(Duration::from_micros(300))
                .ok_or(Latency::NoAnswer)
        }
    }

    fn profiles(links: &str) -> Profiles {
        let mut profiles = Profiles::default();
        profiles
            .append(bydlo_core::import::parse_subscription(links).unwrap())
            .unwrap();
        profiles
    }

    fn run(profiles: &Profiles, dial: impl Dial) -> Vec<(usize, Latency)> {
        let (send, receive) = mpsc::channel();
        assert!(profiles.measure(dial, Cancel::default(), move |progress| {
            send.send(progress).unwrap()
        }));
        let mut rows = Vec::new();
        while let Progress::Row(row, latency) =
            receive.recv_timeout(Duration::from_secs(20)).unwrap()
        {
            rows.push((row, latency));
        }
        rows.sort_by_key(|(row, _)| *row);
        rows
    }

    #[test]
    fn only_tcp_servers_are_dialled() {
        let id = "11111111-2222-3333-4444-555555555555";
        let mut list = profiles(&format!(
            "socks://live.example:1080\nsocks://dead.example:1080\n\
             hysteria2://fake@udp.example:443?sni=udp.example\n\
             tuic://{id}:fake@udp.example:443?sni=udp.example"
        ));
        for (proto, remote, family) in [
            ("tcp-client", "", Some(Family::Any)),
            ("udp", " tcp4", Some(Family::V4)),
            ("tcp6", "", Some(Family::V6)),
            ("tcp", " udp", None),
        ] {
            let text = format!(
                "client\ndev tun\nproto {proto}\nremote first.example 443{remote}\nremote second.example 443\n<ca>\n-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n</ca>\n<cert>\n-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n</cert>\n<key>\n-----BEGIN PRIVATE KEY-----\nYWJj\n-----END PRIVATE KEY-----\n</key>\n"
            );
            let data =
                crate::import::openvpn_import(bydlo_core::openvpn::parse(&text).unwrap(), None)
                    .unwrap();
            assert_eq!(
                tcp_port(&data.profiles[0].profile),
                family.map(|f| (443, f))
            );
            list.append(data).unwrap();
        }
        let dial = Fake::default();
        let dialled = dial.dialled.clone();
        assert_eq!(
            run(&list, dial),
            [
                (0, Latency::Millis(1)),
                (1, Latency::NoAnswer),
                (2, Latency::Unsupported),
                (3, Latency::Unsupported),
                (4, Latency::Millis(1)),
                (5, Latency::Millis(1)),
                (6, Latency::Millis(1)),
                (7, Latency::Unsupported),
            ]
        );
        let mut hosts = dialled.lock().unwrap().clone();
        hosts.sort();
        assert_eq!(
            hosts,
            [
                "dead.example",
                "first.example",
                "first.example",
                "first.example",
                "live.example"
            ]
        );
    }

    #[test]
    fn long_lists_use_a_limited_number_of_connections() {
        let links: Vec<_> = (0..200)
            .map(|i| format!("socks://s{i}.example:1080"))
            .collect();
        let dial = Fake::default();
        let most = dial.most.clone();
        assert_eq!(run(&profiles(&links.join("\n")), dial).len(), 200);
        assert!(most.load(Ordering::SeqCst) <= WORKERS);
    }

    #[test]
    fn a_cancelled_check_stops_before_the_rest_of_the_list() {
        let links: Vec<_> = (0..500)
            .map(|i| format!("socks://s{i}.example:1080"))
            .collect();
        let (send, receive) = mpsc::channel();
        let dial = Fake::default();
        let dialled = dial.dialled.clone();
        let cancel = Cancel::default();
        let list = profiles(&links.join("\n"));
        assert!(list.measure(dial, cancel.clone(), move |progress| {
            send.send(progress).unwrap()
        }));
        receive.recv_timeout(Duration::from_secs(20)).unwrap();
        cancel.cancel();
        while receive.recv_timeout(Duration::from_secs(20)).unwrap() != Progress::Finished {}
        assert!(dialled.lock().unwrap().len() < 500);
    }

    #[test]
    fn mock_and_safe_dev_open_no_connections() {
        let log = RequestLog::default();
        let list = profiles("socks://live.example:1080");
        let (send, receive) = mpsc::channel();
        let mock = SafetyPolicy::from_sources(|_| None, ["--mock"]);
        let cancel = Cancel::default;
        assert!(
            list.check_latency(mock, log.clone(), cancel(), move |progress| {
                let _ = send.send(progress);
            })
        );
        assert_eq!(
            receive.recv_timeout(Duration::from_secs(20)).unwrap(),
            Progress::Row(0, Latency::Millis(42))
        );
        let safe = SafetyPolicy::from_sources(
            |name| (name == "BYDLO_SAFE_DEV").then(|| "1".into()),
            [] as [&str; 0],
        );
        // The lock of the process counts too: with BYDLO_MOCK=1 the answer is simulated.
        let simulated = SafetyPolicy::from_process().engine_mode() == EngineMode::Mock;
        assert_eq!(
            list.check_latency(safe, log.clone(), cancel(), |_| ()),
            simulated
        );
        assert!(log.snapshot_since(0).is_none());
    }
}
