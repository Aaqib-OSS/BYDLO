//! `.bydlo` export and import (ADR-0014). The format and its cryptography live in
//! `bydlo_core::transfer`; this module reads the stores, writes the file atomically and adds
//! imported profiles through the regular import path. No network, no logging of paths,
//! passwords or contents.
use crate::{
    profiles::{ProfileError, Profiles},
    storage::{Accent, Settings, Store, Theme, atomic},
};
use bydlo_core::{
    import::Subscription,
    limits::IMPORT_BYTES,
    transfer::{self, Cost, NONCE, SALT},
};
pub use bydlo_core::{
    profile::Secret,
    transfer::{Appearance, Contents, Error as FormatError, MIN_PASSWORD, Preview},
};
use bydlo_platform::{KeyStore, OsKeyring};
use std::{fs::File, io::Read, path::Path};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Format(#[from] FormatError),
    /// A secret could not be read: an incomplete file is worse than none (lesson of 0.4 #344).
    #[error("cannot read every saved profile")]
    Profiles(#[from] ProfileError),
    #[error("cannot read or write the file")]
    File,
    #[error("secure randomness unavailable")]
    Random,
}

/// Seal every saved profile (and optionally the appearance) into `path`. The previous file
/// survives any failure: the bytes go to a temporary file first (lesson of 0.4 #334).
pub fn export(
    store: &Store,
    path: &Path,
    password: &Secret<String>,
    with_appearance: bool,
) -> Result<usize, Error> {
    export_with(store, OsKeyring, path, password, with_appearance)
}
pub(crate) fn export_with(
    store: &Store,
    keys: impl KeyStore,
    path: &Path,
    password: &Secret<String>,
    with_appearance: bool,
) -> Result<usize, Error> {
    let (bytes, count) = seal_with(store, keys, password, with_appearance)?;
    atomic(path, &bytes).map_err(|_| Error::File)?;
    Ok(count)
}

/// Seal every saved profile into the bytes of a `.bydlo` file and count the profiles. For
/// platforms that write through a document provider instead of a path (Android).
pub fn seal(
    store: &Store,
    password: &Secret<String>,
    with_appearance: bool,
) -> Result<(Vec<u8>, usize), Error> {
    seal_with(store, OsKeyring, password, with_appearance)
}
fn seal_with(
    store: &Store,
    keys: impl KeyStore,
    password: &Secret<String>,
    with_appearance: bool,
) -> Result<(Vec<u8>, usize), Error> {
    if password.expose().chars().count() < MIN_PASSWORD {
        return Err(FormatError::WeakPassword.into());
    }
    let profiles = Profiles::load_with(store, keys)?;
    let appearance = if with_appearance {
        let settings = store
            .settings()
            .map_err(|e| Error::Profiles(ProfileError::Store(e)))?;
        Some(appearance(&settings))
    } else {
        None
    };
    let contents = Contents {
        profiles: profiles.items().map(clone_profile).collect(),
        appearance,
    };
    let mut salt = [0; SALT];
    let mut nonce = [0; NONCE];
    getrandom::fill(&mut salt).map_err(|_| Error::Random)?;
    getrandom::fill(&mut nonce).map_err(|_| Error::Random)?;
    let bytes = transfer::seal(&contents, password, Cost::default(), salt, nonce)?;
    Ok((bytes, contents.profiles.len()))
}

/// Read and authenticate a file. Nothing is written until [`apply`].
pub fn open(path: &Path, password: &Secret<String>) -> Result<Contents, Error> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(IMPORT_BYTES as u64 + 1).read_to_end(&mut bytes))
        .map_err(|_| Error::File)?;
    open_bytes(&zeroize::Zeroizing::new(bytes), password)
}

/// Authenticate and validate the bytes of a `.bydlo` file read from a document provider.
pub fn open_bytes(bytes: &[u8], password: &Secret<String>) -> Result<Contents, Error> {
    Ok(transfer::open(bytes, password)?)
}

/// Outcome of [`apply`].
#[allow(missing_debug_implementations)]
pub struct Applied {
    pub profiles: Profiles,
    /// Index of the first added profile.
    pub first: usize,
    /// Profiles that were added; identical ones are skipped.
    pub added: usize,
}

/// Add the profiles of `contents`; existing ones are never replaced or removed.
/// `active` pins the selected profile like a regular import.
pub fn apply(
    store: &Store,
    current: &Profiles,
    contents: Contents,
    active: Option<usize>,
) -> Result<Applied, Error> {
    apply_with(store, OsKeyring, current, contents, active)
}
pub(crate) fn apply_with(
    store: &Store,
    keys: impl KeyStore,
    current: &Profiles,
    contents: Contents,
    active: Option<usize>,
) -> Result<Applied, Error> {
    let before = current.items().count();
    if contents.profiles.is_empty() {
        return Ok(Applied {
            profiles: current.clone(),
            first: before,
            added: 0,
        });
    }
    let data = Subscription {
        profiles: contents.profiles,
        skipped: Vec::new(),
    };
    match current.import_with(store, keys, data, active) {
        Ok((profiles, first)) => {
            let added = profiles.items().count() - first;
            Ok(Applied {
                profiles,
                first,
                added,
            })
        }
        Err(ProfileError::Duplicate) => Ok(Applied {
            profiles: current.clone(),
            first: before,
            added: 0,
        }),
        Err(e) => Err(e.into()),
    }
}

/// Apply a transferred appearance to `settings`; invalid values keep the current ones.
pub fn apply_appearance(settings: &mut Settings, appearance: &Appearance) {
    settings.theme = match appearance.theme.as_str() {
        "light" => Theme::Light,
        "dark" => Theme::Dark,
        _ => Theme::System,
    };
    if let Some(accent) = Accent::from_name(&appearance.accent) {
        settings.accent = accent;
    }
    settings.tinted = appearance.tinted;
}

fn appearance(settings: &Settings) -> Appearance {
    Appearance {
        theme: match settings.theme {
            Theme::System => "system",
            Theme::Light => "light",
            Theme::Dark => "dark",
        }
        .into(),
        accent: settings.accent.0.to_string(),
        tinted: settings.tinted,
    }
}

fn clone_profile(p: &bydlo_core::profile::ImportedProfile) -> bydlo_core::profile::ImportedProfile {
    use bydlo_core::profile::{Credentials, ImportedProfile};
    let s = |v: &Secret<String>| Secret::new(v.expose().clone());
    ImportedProfile {
        profile: p.profile.clone(),
        credentials: match &p.credentials {
            Credentials::Anonymous => Credentials::Anonymous,
            Credentials::Login { username, password } => Credentials::Login {
                username: s(username),
                password: s(password),
            },
            Credentials::Uuid(id) => Credentials::Uuid(Secret::new(*id.expose())),
            Credentials::Password(v) => Credentials::Password(s(v)),
            Credentials::Tuic { uuid, password } => Credentials::Tuic {
                uuid: Secret::new(*uuid.expose()),
                password: s(password),
            },
            Credentials::OpenVpn(v) => Credentials::OpenVpn(s(v)),
            Credentials::AmneziaWg(v) => Credentials::AmneziaWg(s(v)),
        },
        options: Secret::new(p.options.expose().clone()),
    }
}

/// Android document provider: open, save and share `.bydlo` files (ADR-0014).
#[cfg(target_os = "android")]
pub use bydlo_platform::android::documents;

#[cfg(test)]
mod tests;
