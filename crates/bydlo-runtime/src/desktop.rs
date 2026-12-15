//! Desktop session data. Credentials stay in memory and never enter the view model.
use crate::{
    components::Engine as Kind,
    engines::{self, Connection, Engine},
    safety::SafetyPolicy,
    storage::{Loaded, Store, StoreError, atomic, writer_lock},
    vault::{Vault, VaultError},
};
pub use bydlo_core::import::{Subscription, parse_qr_image, parse_subscription};
pub use bydlo_core::openvpn;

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
use serde::{Deserialize, Serialize};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroU16,
    sync::Arc,
    time::Duration,
};
use tokio::sync::{oneshot, watch};

pub const LOCAL_PROXY: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 10808);
const RECONNECT_ATTEMPTS: u8 = 3;
const RECONNECT_DELAY: Duration = Duration::from_secs(2);

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    Ru,
    En,
}

// Earlier desktop.json files stored the language as an "english" flag.
fn read_language<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Language, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Stored {
        Code(Language),
        Legacy(bool),
    }
    Ok(match Stored::deserialize(input)? {
        Stored::Code(language) => language,
        Stored::Legacy(true) => Language::En,
        Stored::Legacy(false) => Language::Ru,
    })
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Preferences {
    #[serde(alias = "english", deserialize_with = "read_language")]
    pub language: Language,
    pub theme: i32,
    pub accent: i32,
    pub tinted: bool,
    pub tray: bool,
    pub retry: bool,
    pub bypass: bool,
    pub system_proxy: bool,
}
impl Preferences {
    pub fn load(store: &Store) -> io::Result<Self> {
        match std::fs::read(store.directory().join("desktop.json")) {
            Ok(bytes) => {
                let prefs: Self = serde_json::from_slice(&bytes)?;
                if !(0..=2).contains(&prefs.theme) || !(0..=2).contains(&prefs.accent) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                Ok(prefs)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }
    pub fn save(&self, store: &Store) -> io::Result<()> {
        atomic(
            &store.directory().join("desktop.json"),
            &serde_json::to_vec(self)?,
        )
    }
}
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
        Self::read_or_append(store, bydlo_platform::OsKeyring, None, None)
            .map(|(profiles, _)| profiles)
    }

    pub fn import(
        &self,
        store: &Store,
        data: Subscription,
        active: Option<usize>,
    ) -> Result<(Self, usize), ProfileError> {
        let pinned = match active {
            Some(i) => Some((i, self.0.get(i).ok_or(ProfileError::Changed)?.as_ref())),
            None => None,
        };
        Self::read_or_append(store, bydlo_platform::OsKeyring, Some(data), pinned)
    }

    fn read_or_append(
        store: &Store,
        keys: impl bydlo_platform::KeyStore,
        data: Option<Subscription>,
        pinned: Option<(usize, &ImportedProfile)>,
    ) -> Result<(Self, usize), ProfileError> {
        let _guard = writer_lock(store.directory()).map_err(StoreError::Io)?;
        let Loaded::Current(mut state) = store.load()? else {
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
        prefs: Preferences,
        store: &Store,
    ) -> Option<Session> {
        let profile = self.0.get(index)?.clone();
        let data = store.directory().to_owned();
        let proxy = cfg!(windows) && prefs.system_proxy;
        let (stop, shutdown) = oneshot::channel();
        let (engine, meter) = engines::session_with_options(policy, proxy);
        let state = engine.state();
        let task = tokio::spawn(async move {
            let connection = Connection {
                data: &data,
                profile: &profile,
                mode: Mode::Proxy(
                    NonZeroU16::new(LOCAL_PROXY.port()).ok_or(engines::Error::PortUnavailable)?,
                ),
                routing: if prefs.bypass {
                    Routing::EXCEPT_RUSSIAN
                } else {
                    Routing::All
                },
                selection: proxy.then_some((Kind::SingBox, None)),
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

    #[test]
    fn preferences_roundtrip_and_future_schema() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let prefs = Preferences {
            language: Language::En,
            theme: 2,
            tinted: true,
            ..Default::default()
        };
        prefs.save(&store).unwrap();
        assert_eq!(Preferences::load(&store).unwrap(), prefs);
        for (flag, language) in [(true, Language::En), (false, Language::Ru)] {
            std::fs::write(
                dir.path().join("desktop.json"),
                format!(r#"{{"english":{flag}}}"#),
            )
            .unwrap();
            assert_eq!(Preferences::load(&store).unwrap().language, language);
        }
        std::fs::write(dir.path().join("desktop.json"), r#"{"theme":3}"#).unwrap();
        assert!(Preferences::load(&store).is_err());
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
                Preferences::default(),
                &Store::at("unused".into()),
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
