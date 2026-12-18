//! Versioned public state. Recovery is explicit and preserves the damaged original.
use bydlo_core::{
    color::{self, Rgb},
    profile::Profile,
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};
use thiserror::Error;

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    Ru,
    En,
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

/// Any accent colour, saved as `#rrggbb`. The names of the first three
/// presets from earlier versions are still read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accent(pub Rgb);

impl Accent {
    pub const IRIS: Self = Self(color::PRESETS[0].0);
    pub const JADE: Self = Self(color::PRESETS[1].0);
    pub const COPPER: Self = Self(color::PRESETS[2].0);

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name {
            "iris" => Some(Self::IRIS),
            "jade" => Some(Self::JADE),
            "copper" => Some(Self::COPPER),
            hex => Rgb::parse(hex).map(Self),
        }
    }
}
impl Default for Accent {
    fn default() -> Self {
        Self::IRIS
    }
}
impl Serialize for Accent {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_string())
    }
}
impl<'de> Deserialize<'de> for Accent {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::from_name(&text).ok_or_else(|| serde::de::Error::custom("invalid accent"))
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// None keeps the default distinct from an explicit choice before 0.4 migration.
    pub language: Option<Language>,
    pub auto_update_subscriptions: bool,
    pub theme: Theme,
    pub accent: Accent,
    pub tinted: bool,
    pub tray: bool,
    pub retry: bool,
    pub bypass: bool,
    pub system_proxy: bool,
    /// "Whole device" (TUN through the helper) for sing-box and Xray profiles (#702).
    #[serde(default)]
    pub device_mode: bool,
}

impl Settings {
    fn import_desktop(&mut self, bytes: &[u8]) {
        // Read fields independently so a bad index cannot discard other choices.
        let Ok(old) = serde_json::from_slice::<serde_json::Value>(bytes) else {
            return;
        };
        self.language = old["language"]
            .as_str()
            .and_then(Language::from_code)
            .or_else(|| {
                old["english"]
                    .as_bool()
                    .map(|en| if en { Language::En } else { Language::Ru })
            })
            .or(self.language);
        self.theme = match old["theme"].as_u64() {
            Some(1) => Theme::Light,
            Some(2) => Theme::Dark,
            _ => Theme::System,
        };
        self.accent = match old["accent"].as_u64() {
            Some(1) => Accent::JADE,
            Some(2) => Accent::COPPER,
            _ => Accent::IRIS,
        };
        self.tinted = old["tinted"].as_bool().unwrap_or_default();
        self.tray = old["tray"].as_bool().unwrap_or_default();
        self.retry = old["retry"].as_bool().unwrap_or_default();
        self.bypass = old["bypass"].as_bool().unwrap_or_default();
        self.system_proxy = old["system_proxy"].as_bool().unwrap_or_default();
    }
}

impl Language {
    pub(crate) fn from_code(code: &str) -> Option<Self> {
        match code {
            "ru" => Some(Self::Ru),
            "en" => Some(Self::En),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedProfile {
    pub id: String,
    pub profile: Profile,
}
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub settings: Settings,
    pub profiles: Vec<SavedProfile>,
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("data directory unavailable")]
    Directory,
    #[error("cannot access local data")]
    Io(#[from] io::Error),
    #[error("state file damaged; original preserved")]
    Damaged,
    #[error("unknown schema version {0}")]
    Version(u64),
}
#[derive(Debug)]
pub struct Store {
    dir: PathBuf,
}
#[derive(Debug)]
pub enum Loaded {
    Current(State),
    Recovered(State),
}

/// Serialize read-modify-replace operations, including initial key creation.
pub(crate) fn writer_lock(dir: &Path) -> io::Result<fs::File> {
    Ok(exclusive_lock(dir, "writer.lock")?)
}

pub(crate) fn exclusive_lock(dir: &Path, name: &str) -> Result<fs::File, fs::TryLockError> {
    fs::create_dir_all(dir).map_err(fs::TryLockError::Error)?;
    let file = fs::File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join(name))
        .map_err(fs::TryLockError::Error)?;
    file.try_lock()?;
    Ok(file)
}

pub fn atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Document<T> {
    version: u64,
    state: T,
}

const CURRENT_VERSION: u64 = 3;

enum Snapshot {
    Ready(Loaded),
    Upgrade(State),
}

fn decode(bytes: &[u8]) -> Result<Document<State>, StoreError> {
    let doc: Document<serde_json::Value> = serde_json::from_slice(bytes).map_err(|_| {
        // A future schema may change the envelope itself. Check its version
        // before offering recovery, keeping known schemas strict.
        #[derive(Deserialize)]
        struct Header {
            version: u64,
        }
        match serde_json::from_slice::<Header>(bytes) {
            Ok(header) if header.version > CURRENT_VERSION => StoreError::Version(header.version),
            _ => StoreError::Damaged,
        }
    })?;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct V1 {
        language: Option<String>,
        profiles: Vec<SavedProfile>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct V2 {
        settings: V2Settings,
        profiles: Vec<SavedProfile>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct V2Settings {
        language: Option<String>,
        auto_update_subscriptions: bool,
    }
    let (language, auto_update_subscriptions, profiles) = match doc.version {
        1 => {
            let old: V1 = serde_json::from_value(doc.state).map_err(|_| StoreError::Damaged)?;
            (old.language, false, old.profiles)
        }
        2 => {
            let old: V2 = serde_json::from_value(doc.state).map_err(|_| StoreError::Damaged)?;
            (
                old.settings.language,
                old.settings.auto_update_subscriptions,
                old.profiles,
            )
        }
        CURRENT_VERSION => {
            return serde_json::from_value(doc.state)
                .map(|state| Document {
                    version: doc.version,
                    state,
                })
                .map_err(|_| StoreError::Damaged);
        }
        v => return Err(StoreError::Version(v)),
    };
    Ok(Document {
        version: doc.version,
        state: State {
            settings: Settings {
                language: language.as_deref().and_then(Language::from_code),
                auto_update_subscriptions,
                ..Settings::default()
            },
            profiles,
        },
    })
}
impl Store {
    pub fn local() -> Result<Self, StoreError> {
        Ok(Self::at(
            bydlo_platform::data_directory().ok_or(StoreError::Directory)?,
        ))
    }
    pub fn at(dir: PathBuf) -> Self {
        Self { dir }
    }
    pub fn directory(&self) -> &Path {
        &self.dir
    }
    fn path(&self) -> PathBuf {
        self.dir.join("state.json")
    }
    fn backup(&self) -> PathBuf {
        self.dir.join("state.bak")
    }
    pub fn load(&self) -> Result<Loaded, StoreError> {
        match self.snapshot()? {
            Snapshot::Ready(loaded) => Ok(loaded),
            Snapshot::Upgrade(_) => {
                // Re-read under the lock in case another writer upgraded first.
                let _lock = writer_lock(&self.dir)?;
                self.load_locked()
            }
        }
    }

    fn snapshot(&self) -> Result<Snapshot, StoreError> {
        match fs::read(self.path()) {
            Ok(bytes) => match decode(&bytes) {
                Ok(doc) if doc.version == CURRENT_VERSION => {
                    return Ok(Snapshot::Ready(Loaded::Current(doc.state)));
                }
                Ok(doc) => return Ok(Snapshot::Upgrade(doc.state)),
                Err(StoreError::Damaged) => {}
                Err(e) => return Err(e),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !self.backup().try_exists()? {
                    return if self.dir.join("desktop.json").try_exists()? {
                        Ok(Snapshot::Upgrade(State::default()))
                    } else {
                        Ok(Snapshot::Ready(Loaded::Current(State::default())))
                    };
                }
            }
            Err(e) => return Err(e.into()),
        }
        let bytes = fs::read(self.backup()).map_err(|_| StoreError::Damaged)?;
        Ok(Snapshot::Ready(Loaded::Recovered(decode(&bytes)?.state)))
    }

    pub(crate) fn load_locked(&self) -> Result<Loaded, StoreError> {
        let mut state = match self.snapshot()? {
            Snapshot::Ready(loaded) => return Ok(loaded),
            Snapshot::Upgrade(state) => state,
        };
        // Publishing v3 marks the import complete. Leave the original file untouched.
        match fs::read(self.dir.join("desktop.json")) {
            Ok(bytes) => state.settings.import_desktop(&bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        self.save_locked(&state)?;
        Ok(Loaded::Current(state))
    }

    pub fn settings(&self) -> Result<Settings, StoreError> {
        match self.load()? {
            Loaded::Current(state) => Ok(state.settings),
            Loaded::Recovered(_) => Err(StoreError::Damaged),
        }
    }

    /// Keep profiles and subscription settings written after the window opened.
    pub fn save_desktop(&self, mut settings: Settings) -> Result<(), StoreError> {
        let _lock = writer_lock(&self.dir)?;
        let Loaded::Current(mut state) = self.load_locked()? else {
            return Err(StoreError::Damaged);
        };
        settings.auto_update_subscriptions = state.settings.auto_update_subscriptions;
        if state.settings.language.is_none() && settings.language == Some(Language::Ru) {
            settings.language = None;
        }
        if state.settings != settings {
            state.settings = settings;
            self.save_locked(&state)?;
        }
        Ok(())
    }

    pub fn save(&self, state: &State) -> Result<(), StoreError> {
        let _lock = writer_lock(&self.dir)?;
        self.save_locked(state)
    }
    /// Caller holds writer_lock for the entire read/modify/publish transaction.
    pub(crate) fn save_locked(&self, state: &State) -> Result<(), StoreError> {
        let bytes = serde_json::to_vec(&Document {
            version: CURRENT_VERSION,
            state,
        })
        .map_err(|_| StoreError::Damaged)?;
        match fs::read(self.path()) {
            Ok(old) => {
                decode(&old)?;
                atomic(&self.backup(), &old)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if self.backup().try_exists()? {
                    return Err(StoreError::Damaged);
                }
                atomic(&self.backup(), &bytes)?;
            }
            Err(e) => return Err(e.into()),
        }
        atomic(&self.path(), &bytes)?;
        Ok(())
    }
    /// Call after the user accepts recovery. Never overwrite an unknown newer schema.
    pub fn restore_backup(&self) -> Result<(), StoreError> {
        let _lock = writer_lock(&self.dir)?;
        if !matches!(self.snapshot()?, Snapshot::Ready(Loaded::Recovered(_))) {
            return Err(StoreError::Damaged);
        }
        let bytes = fs::read(self.backup())?;
        decode(&bytes)?;
        if self.path().try_exists()? {
            let mut damaged = tempfile::Builder::new()
                .prefix("state-damaged-")
                .tempfile_in(&self.dir)?;
            damaged.write_all(&fs::read(self.path())?)?;
            damaged.as_file().sync_all()?;
            damaged.keep().map_err(|e| e.error)?;
        }
        atomic(&self.path(), &bytes)?;
        Ok(())
    }
}
