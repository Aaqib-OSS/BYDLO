//! Desktop session data. Credentials stay in memory and never enter the view model.
use crate::{
    components::Engine as Kind,
    engines::{self, Connection, Engine},
    safety::SafetyPolicy,
    storage::{Store, atomic},
};
pub use bydlo_core::import::{Subscription, parse_qr_image, parse_subscription};
use bydlo_core::{
    generate::{Mode, Routing},
    profile::{ImportedProfile, Protocol},
};
use serde::{Deserialize, Serialize};
use std::{io, num::NonZeroU16, sync::Arc, time::Duration};
use tokio::sync::{oneshot, watch};

#[derive(Default, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Preferences {
    pub english: bool,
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
#[derive(Default)]
#[allow(missing_debug_implementations)]
pub struct Profiles(Vec<Arc<ImportedProfile>>);
impl Profiles {
    /// Keep credentials and free-form transport settings out of UI labels.
    pub fn labels(&self) -> impl Iterator<Item = (String, &'static str)> + '_ {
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
            };
            (name, protocol)
        })
    }
    pub fn append(&mut self, data: Subscription) -> Option<usize> {
        let index = self.0.len();
        if data.profiles.is_empty() || index + data.profiles.len() > 2048 {
            return None;
        }
        self.0.extend(data.profiles.into_iter().map(Arc::new));
        Some(index)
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
        let engine = engines::session_with_options(policy, proxy);
        let state = engine.state();
        let task = tokio::spawn(async move {
            let connection = Connection {
                data: &data,
                profile: &profile,
                mode: Mode::Proxy(NonZeroU16::new(10808).ok_or(engines::Error::PortUnavailable)?),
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
                if prefs.retry { 3 } else { 0 },
                Duration::from_secs(2),
                shutdown,
            )
            .await
        });
        Some(Session {
            stop: Some(stop),
            state,
            task,
        })
    }
}
#[derive(Debug)]
pub struct Session {
    stop: Option<oneshot::Sender<()>>,
    state: watch::Receiver<engines::State>,
    pub task: tokio::task::JoinHandle<Result<(), engines::Error>>,
}
impl Session {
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
    #[test]
    fn preferences_roundtrip_and_future_schema() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().into());
        let prefs = Preferences {
            english: true,
            theme: 2,
            tinted: true,
            ..Default::default()
        };
        prefs.save(&store).unwrap();
        assert_eq!(Preferences::load(&store).unwrap(), prefs);
        std::fs::write(dir.path().join("desktop.json"), r#"{"theme":3}"#).unwrap();
        assert!(Preferences::load(&store).is_err());
    }
    #[tokio::test]
    async fn imported_credentials_never_reach_labels_and_mock_disconnects() {
        let mut profiles = Profiles::default();
        let data = parse_subscription("socks://user:secret@example.org:1234#Tokyo").unwrap();
        assert_eq!(profiles.append(data), Some(0));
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
        session.stop();
        session.task.await.unwrap().unwrap();
    }
}
