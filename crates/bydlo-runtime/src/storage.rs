//! Versioned public state. Recovery is explicit and preserves the damaged original.
use bydlo_core::profile::Profile;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};
use thiserror::Error;

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub language: Option<String>,
    pub auto_update_subscriptions: bool,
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

const CURRENT_VERSION: u64 = 2;

fn decode(bytes: &[u8]) -> Result<State, StoreError> {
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
    match doc.version {
        1 => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Legacy {
                language: Option<String>,
                profiles: Vec<SavedProfile>,
            }
            let old: Legacy = serde_json::from_value(doc.state).map_err(|_| StoreError::Damaged)?;
            Ok(State {
                settings: Settings {
                    language: old.language,
                    ..Settings::default()
                },
                profiles: old.profiles,
            })
        }
        CURRENT_VERSION => serde_json::from_value(doc.state).map_err(|_| StoreError::Damaged),
        v => Err(StoreError::Version(v)),
    }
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
        match fs::read(self.path()) {
            Ok(b) => match decode(&b) {
                Ok(state) => return Ok(Loaded::Current(state)),
                Err(StoreError::Damaged) => {}
                Err(e) => return Err(e),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !self.backup().try_exists()? {
                    return Ok(Loaded::Current(State::default()));
                }
            }
            Err(e) => return Err(e.into()),
        }
        let bytes = fs::read(self.backup()).map_err(|_| StoreError::Damaged)?;
        decode(&bytes).map(Loaded::Recovered)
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
        if !matches!(self.load()?, Loaded::Recovered(_)) {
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
