//! Desktop session data. Credentials stay in memory and never enter the view model.
#![cfg(not(target_os = "android"))]

use crate::{
    components::Engine as Kind,
    engines::{self, Connection, Engine},
    safety::SafetyPolicy,
    storage::{Loaded, Settings, Store, StoreError, writer_lock},
    vault::{Vault, VaultError},
};
pub use bydlo_core::import::{Subscription, parse_qr_image, parse_subscription};
pub use bydlo_core::openvpn;
pub use bydlo_platform::is_linux_root;

/// The OS entry is the only source of truth. Never register development sessions.
fn login_entry(policy: SafetyPolicy) -> std::io::Result<impl bydlo_platform::autostart::Autostart> {
    let policy = policy.with_process();
    if policy.is_safe_dev() || policy.engine_mode() == crate::safety::EngineMode::Mock {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    bydlo_platform::autostart::current_user().ok_or(std::io::ErrorKind::Unsupported.into())
}

pub fn autostart_enabled(policy: SafetyPolicy) -> std::io::Result<bool> {
    use bydlo_platform::autostart::Autostart;
    login_entry(policy)?.is_enabled()
}

pub fn set_autostart(policy: SafetyPolicy, enabled: bool) -> std::io::Result<()> {
    use bydlo_platform::autostart::{Autostart, LaunchCommand};
    let entry = login_entry(policy)?;
    if enabled {
        entry.enable(&LaunchCommand {
            program: std::env::current_exe()?,
            args: Vec::new(),
        })
    } else {
        entry.disable()
    }
}

/// Import a device profile without resolving peer names or exposing keys in metadata.
pub fn amneziawg_import(
    text: &str,
    name: Option<String>,
) -> Result<Subscription, bydlo_core::tunnel_import::Invalid> {
    use bydlo_core::{
        generate::amneziawg_conf,
        profile::{Credentials, Profile, Secret},
        tunnel_import::{Invalid, wireguard},
    };
    let wg = wireguard(text)?;
    let (host, port) = wg.peers.first().ok_or(Invalid(1))?.endpoint.clone();
    Ok(Subscription {
        profiles: vec![ImportedProfile {
            profile: Profile {
                name,
                host,
                port,
                protocol: Protocol::AmneziaWg,
                transport: None,
                security: None,
                server_name: None,
            },
            credentials: Credentials::AmneziaWg(amneziawg_conf(&wg)),
            options: Secret::new(Vec::new()),
        }],
        skipped: Vec::new(),
    })
}

/// True when the text looks like an OpenVPN file rather than links or a subscription.
pub fn is_openvpn(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim();
        line == "client" || line == "tls-client" || line.starts_with("remote ")
    })
}

/// One OpenVPN profile as an import batch. The caller attaches a login first if needed.
pub fn openvpn_import(
    config: openvpn::Config,
    name: Option<String>,
) -> Result<Subscription, openvpn::Error> {
    if config.needs_credentials() {
        return Err(openvpn::Error::Missing("login"));
    }
    Ok(Subscription {
        profiles: vec![config.into_profile(name)?],
        skipped: Vec::new(),
    })
}
use bydlo_core::{
    generate::{Mode, Routing},
    profile::{ImportedProfile, Protocol},
};
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroU16,
    sync::Arc,
    time::Duration,
};
use tokio::sync::{oneshot, watch};

pub const LOCAL_PROXY: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 10808);
const RECONNECT_ATTEMPTS: u8 = 3;
const RECONNECT_DELAY: Duration = Duration::from_secs(2);

pub const MAX_PROFILES: usize = 2048;

#[derive(Debug, thiserror::Error)]
pub enum ProfileError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error("profile limit reached")]
    Limit,
    #[error("profile recovery required")]
    Recovery,
    #[error("all profiles are already present")]
    Duplicate,
    #[error("active profile changed on disk")]
    Changed,
}

#[derive(Default, Clone)]
#[allow(missing_debug_implementations)]
pub struct Profiles(Vec<Arc<ImportedProfile>>);
// Bucket by public fields only. Equality also checks credentials and options.
#[derive(PartialEq, Eq)]
struct Entry<'a>(&'a ImportedProfile);
impl std::hash::Hash for Entry<'_> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.profile.hash(state);
    }
}

fn additions<'a>(
    existing: impl ExactSizeIterator<Item = &'a ImportedProfile>,
    data: Subscription,
) -> Result<Vec<ImportedProfile>, ProfileError> {
    let mut remaining = MAX_PROFILES.saturating_sub(existing.len());
    let mut seen = existing
        .map(Entry)
        .collect::<std::collections::HashSet<_>>();
    let mut keep = Vec::new();
    for profile in &data.profiles {
        let fresh = seen.insert(Entry(profile));
        keep.push(fresh);
        if fresh {
            remaining = remaining.checked_sub(1).ok_or(ProfileError::Limit)?;
        }
    }
    drop(seen);
    let new = data
        .profiles
        .into_iter()
        .zip(keep)
        .filter_map(|(item, keep)| keep.then_some(item))
        .collect::<Vec<_>>();
    if new.is_empty() {
        return Err(ProfileError::Duplicate);
    }
    Ok(new)
}

impl Profiles {
    pub fn load(store: &Store) -> Result<Self, ProfileError> {
        Self::load_with(store, bydlo_platform::OsKeyring)
    }
    pub(crate) fn load_with(
        store: &Store,
        keys: impl bydlo_platform::KeyStore,
    ) -> Result<Self, ProfileError> {
        Self::read_or_append(store, keys, None, None).map(|(profiles, _)| profiles)
    }

    pub fn import(
        &self,
        store: &Store,
        data: Subscription,
        active: Option<usize>,
    ) -> Result<(Self, usize), ProfileError> {
        self.import_with(store, bydlo_platform::OsKeyring, data, active)
    }
    pub(crate) fn import_with(
        &self,
        store: &Store,
        keys: impl bydlo_platform::KeyStore,
        data: Subscription,
        active: Option<usize>,
    ) -> Result<(Self, usize), ProfileError> {
        let pinned = match active {
            Some(i) => Some((i, self.0.get(i).ok_or(ProfileError::Changed)?.as_ref())),
            None => None,
        };
        Self::read_or_append(store, keys, Some(data), pinned)
    }

    fn read_or_append(
        store: &Store,
        keys: impl bydlo_platform::KeyStore,
        data: Option<Subscription>,
        pinned: Option<(usize, &ImportedProfile)>,
    ) -> Result<(Self, usize), ProfileError> {
        let _guard = writer_lock(store.directory()).map_err(StoreError::Io)?;
        let Loaded::Current(mut state) = store.load_locked()? else {
            return Err(ProfileError::Recovery);
        };
        let index = state.profiles.len();
        if index > MAX_PROFILES {
            return Err(ProfileError::Limit);
        }
        let vault = Vault::new(store, keys);
        // Validate the current bindings before publishing any additional record.
        let mut items = vault.unlock_all(&state.profiles)?;
        if let Some((i, active)) = pinned
            && items.get(i) != Some(active)
        {
            return Err(ProfileError::Changed);
        }
        if let Some(data) = data {
            let new = additions(items.iter(), data)?;
            // A crash between the writes can leave unreferenced encrypted records,
            // never public profiles with missing secrets. Preserve backup bindings.
            state.profiles.extend(vault.append_locked(&new)?);
            store.save_locked(&state)?;
            items.extend(new);
        }
        Ok((Self(items.into_iter().map(Arc::new).collect()), index))
    }

    /// Unlocked profiles, for the `.bydlo` export only.
    pub(crate) fn items(&self) -> impl Iterator<Item = &ImportedProfile> {
        self.0.iter().map(Arc::as_ref)
    }

    /// Keep credentials and free-form transport settings out of UI labels.
    pub fn labels(&self) -> impl ExactSizeIterator<Item = (String, &'static str)> + '_ {
        self.0.iter().map(|entry| {
            let profile = &entry.profile;
            let name = profile
                .name
                .as_deref()
                .unwrap_or_default()
                .chars()
                .filter(|c| !c.is_control())
                .take(80)
                .collect::<String>();
            let name = if name.trim().is_empty() {
                profile
                    .host
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(80)
                    .collect()
            } else {
                name
            };
            let protocol = match profile.protocol {
                Protocol::Socks => "SOCKS",
                Protocol::Http => "HTTP",
                Protocol::Vless => "VLESS",
                Protocol::Vmess { .. } => "VMess",
                Protocol::Trojan => "Trojan",
                Protocol::Shadowsocks { .. } => "Shadowsocks",
                Protocol::Hysteria2 => "Hysteria 2",
                Protocol::Tuic => "TUIC",
                Protocol::OpenVpn => "OpenVPN",
                Protocol::AmneziaWg => "AmneziaWG",
            };
            (name, protocol)
        })
    }
    pub fn append(&mut self, data: Subscription) -> Result<usize, ProfileError> {
        let index = self.0.len();
        let new = additions(self.0.iter().map(Arc::as_ref), data)?;
        self.0.extend(new.into_iter().map(Arc::new));
        Ok(index)
    }
    pub fn connect(
        &self,
        index: usize,
        policy: SafetyPolicy,
        prefs: Settings,
        store: &Store,
        log: crate::network::RequestLog,
    ) -> Option<Session> {
        let profile = self.0.get(index)?.clone();
        let data = store.directory().to_owned();
        let options = Options::new(
            &profile.profile.protocol,
            &prefs,
            crate::recovery::system_proxy_available(),
        );
        let proxy = options.system_proxy;
        let (stop, shutdown) = oneshot::channel();
        let (engine, meter) = engines::session_with_options(policy, proxy, log);
        let state = engine.state();
        let task = tokio::spawn(async move {
            let connection = Connection {
                data: &data,
                profile: &profile,
                mode: if options.tun {
                    Mode::Tun
                } else {
                    Mode::Proxy(
                        NonZeroU16::new(LOCAL_PROXY.port())
                            .ok_or(engines::Error::PortUnavailable)?,
                    )
                },
                routing: if prefs.bypass {
                    Routing::EXCEPT_RUSSIAN
                } else {
                    Routing::All
                },
                selection: options.engine.map(|kind| (kind, None)),
            };
            engines::run_connection(
                engine,
                &connection,
                if prefs.retry { RECONNECT_ATTEMPTS } else { 0 },
                RECONNECT_DELAY,
                shutdown,
            )
            .await
        });
        Some(Session {
            meter,
            stop: Some(stop),
            state,
            task,
        })
    }
}
/// Whether sing-box and Xray profiles can run in "whole device" mode here: TUN needs the helper,
/// which exists on Windows and Linux only (no macOS TUN yet, #573).
pub const DEVICE_MODE: bool = cfg!(any(windows, target_os = "linux"));

/// How one profile connects with the saved preferences.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// TUN through the helper instead of the local proxy.
    pub tun: bool,
    /// System proxy pointed at the local proxy. Never in device mode.
    pub system_proxy: bool,
    /// Engine required by the mode, `None` for any bundled engine.
    pub engine: Option<Kind>,
}
impl Options {
    pub fn new(protocol: &Protocol, prefs: &Settings, system_proxy_available: bool) -> Self {
        let tun = protocol.requires_device_mode() || (prefs.device_mode && DEVICE_MODE);
        let system_proxy = !tun && system_proxy_available && prefs.system_proxy;
        // The Windows helper routes TUN for sing-box only; Xray has no automatic routing there.
        let windows_tun = tun && !protocol.requires_device_mode() && cfg!(windows);
        Self {
            tun,
            system_proxy,
            engine: (system_proxy || windows_tun).then_some(Kind::SingBox),
        }
    }
}

#[derive(Debug)]
pub struct Session {
    meter: watch::Receiver<crate::network::counters::Meter>,
    stop: Option<oneshot::Sender<()>>,
    state: watch::Receiver<engines::State>,
    pub task: tokio::task::JoinHandle<Result<(), engines::Error>>,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionStats {
    pub seconds: u64,
    pub bytes: Option<(u64, u64)>,
}

impl Session {
    /// Current continuous connection. A reconnect starts a new engine and resets both totals.
    pub fn stats(&self) -> SessionStats {
        let meter = *self.meter.borrow();
        SessionStats {
            seconds: meter.started.map_or(0, |start| start.elapsed().as_secs()),
            bytes: meter
                .traffic
                .map(|traffic| (traffic.received, traffic.sent)),
        }
    }

    pub fn stop(&mut self) {
        self.stop.take();
    }
    pub fn state(&self) -> engines::State {
        if self.stop.is_none() {
            return engines::State::Stopping;
        }
        match *self.state.borrow() {
            engines::State::Running => engines::State::Running,
            _ => engines::State::Starting,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bydlo_platform::{KeyStore, KeyringUnavailable};
    use std::cell::RefCell;

    #[test]
    fn selected_mode_reaches_the_connection_options() {
        let prefs = |device_mode, system_proxy| Settings {
            device_mode,
            system_proxy,
            ..Settings::default()
        };
        // Proxy mode keeps the local proxy and the optional system proxy (sing-box only).
        let proxy = Options::new(&Protocol::Vless, &prefs(false, true), true);
        assert_eq!(
            proxy,
            Options {
                tun: false,
                system_proxy: true,
                engine: Some(Kind::SingBox)
            }
        );
        assert_eq!(
            Options::new(&Protocol::Vless, &prefs(false, false), true).engine,
            None
        );
        // Device mode never touches the system proxy; Windows routes TUN for sing-box only.
        let device = Options::new(&Protocol::Vless, &prefs(true, true), true);
        assert_eq!(device.tun, DEVICE_MODE);
        assert_eq!(device.system_proxy, !DEVICE_MODE);
        if DEVICE_MODE {
            let expected = cfg!(windows).then_some(Kind::SingBox);
            assert_eq!(device.engine, expected);
        }
        // AmneziaWG and OpenVPN are always device-mode, whatever the preference says.
        for protocol in [Protocol::AmneziaWg, Protocol::OpenVpn] {
            for device_mode in [false, true] {
                let options = Options::new(&protocol, &prefs(device_mode, true), true);
                assert!(options.tun && !options.system_proxy && options.engine.is_none());
            }
        }
    }

    #[derive(Default)]
    struct Keys(RefCell<Option<Vec<u8>>>);
    impl KeyStore for &Keys {
        fn load(&self) -> Result<Option<Vec<u8>>, KeyringUnavailable> {
            Ok(self.0.borrow().clone())
        }
        fn save(&self, key: &[u8]) -> Result<(), KeyringUnavailable> {
            self.0.replace(Some(key.to_vec()));
            Ok(())
        }
    }

    #[test]
    fn amneziawg_config_roundtrips_only_in_the_vault() {
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let text = format!(
            "[Interface]\nPrivateKey={key}\nAddress=10.8.0.2/32\nJc=3\n[Peer]\nPublicKey={key}\nEndpoint=vpn.example.org:51820\nAllowedIPs=0.0.0.0/0\n"
        );
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let keys = Keys::default();
        let batch = amneziawg_import(&text, None).unwrap();
        Profiles::read_or_append(&store, &keys, Some(batch), None).unwrap();
        let (profiles, _) = Profiles::read_or_append(&store, &keys, None, None).unwrap();
        assert_eq!(
            profiles.labels().next(),
            Some(("vpn.example.org".into(), "AmneziaWG"))
        );
        assert!(
            matches!(&profiles.0[0].credentials, bydlo_core::profile::Credentials::AmneziaWg(conf) if conf.expose() == &text)
        );
        let state = std::fs::read_to_string(dir.path().join("state.json")).unwrap();
        assert!(!state.contains(key) && !state.contains("PrivateKey"));
    }

    #[test]
    fn batch_import_roundtrips_and_refuses_missing_keys_or_damaged_state() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let keys = Keys::default();
        let batch = || {
            parse_subscription("socks://alice:private-password@example.org:1080#Home\nsocks://example.net:8080#Work").unwrap()
        };
        let add = || Profiles::read_or_append(&store, &keys, Some(batch()), None);
        assert_eq!(add().unwrap().1, 0);
        let encrypted = || std::fs::read(dir.path().join("secrets.bin")).unwrap();
        let original = encrypted();
        let public_files = || {
            ["state.json", "state.bak"].map(|file| std::fs::read(dir.path().join(file)).unwrap())
        };
        let original_public = public_files();
        assert!(matches!(add(), Err(ProfileError::Duplicate)));
        assert_eq!(original, encrypted());
        assert_eq!(original_public, public_files());
        let current = Profiles::read_or_append(&store, &keys, None, None)
            .unwrap()
            .0;
        let more = || {
            parse_subscription("socks://example.net:8080#Work\nsocks://example.org:1234#New\nsocks://example.org:1234#New\nsocks://alice:other@example.org:1080#Home").unwrap()
        };
        assert!(matches!(
            Profiles::read_or_append(&store, &keys, Some(more()), Some((0, &current.0[1]))),
            Err(ProfileError::Changed)
        ));
        assert_eq!(original, encrypted());
        assert_eq!(
            Profiles::read_or_append(&store, &keys, Some(more()), Some((1, &current.0[1])))
                .unwrap()
                .1,
            2
        );
        let (reopened, _) = Profiles::read_or_append(&store, &keys, None, None).unwrap();
        assert_eq!(reopened.labels().count(), 4);
        assert!(
            matches!(&reopened.0[0].credentials, bydlo_core::profile::Credentials::Login { password, .. } if password.expose()=="private-password")
        );
        for file in ["state.json", "state.bak"] {
            let public = std::fs::read_to_string(dir.path().join(file)).unwrap();
            assert!(!public.contains("private-password") && !public.contains("alice"));
        }
        let before = encrypted();
        let key = keys.0.take();
        assert!(matches!(
            add(),
            Err(ProfileError::Vault(VaultError::MissingKey))
        ));
        keys.0.replace(key);
        std::fs::write(dir.path().join("state.json"), b"bad").unwrap();
        assert!(matches!(add(), Err(ProfileError::Recovery)));
        assert_eq!(before, encrypted());
        store.restore_backup().unwrap();
        assert_eq!(
            Profiles::read_or_append(&store, &keys, None, None)
                .unwrap()
                .0
                .labels()
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn imported_credentials_never_reach_labels_and_mock_disconnects() {
        let mut profiles = Profiles::default();
        let data = parse_subscription("socks://user:secret@example.org:1234#Tokyo").unwrap();
        assert_eq!(profiles.append(data).unwrap(), 0);
        assert_eq!(
            profiles.labels().next(),
            Some(("Tokyo".to_owned(), "SOCKS"))
        );
        let policy = SafetyPolicy::from_sources(|_| None, ["--mock"]);
        let mut session = profiles
            .connect(
                0,
                policy,
                Settings::default(),
                &Store::at("unused".into()),
                Default::default(),
            )
            .unwrap();
        session
            .state
            .wait_for(|s| *s == engines::State::Running)
            .await
            .unwrap();
        assert_eq!(session.stats().bytes, None);
        session.stop();
        session.task.await.unwrap().unwrap();
    }
}
