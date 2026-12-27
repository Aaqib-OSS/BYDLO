//! One-time copy of BYDLO 0.4 profiles into 0.9 (#575). 0.4 files and vault entries are
//! only read. A marker in the 0.9 data directory stops later runs, so profiles the user
//! deletes in 0.9 do not come back.
use crate::{
    storage::{Language, Loaded, Store, StoreError, atomic, writer_lock},
    vault::{Vault, VaultError},
};
pub use bydlo_core::legacy04::SkipReason;
use bydlo_core::legacy04::{self, DocumentError};
use bydlo_platform::{
    KeyStore,
    legacy04::{LegacySecretError, LegacySecrets},
};
use std::{fs, io, path::Path};
use thiserror::Error;

const MARKER: &str = "migrated-0.4";

#[derive(Debug, Error)]
pub enum MigrationError {
    #[error("no BYDLO 0.4 data found")]
    NoLegacyData,
    #[error("0.4 data was already migrated")]
    AlreadyDone,
    #[error("0.4 profiles come from a newer version")]
    NewerVersion,
    #[error("0.4 profiles file is damaged")]
    Damaged,
    #[error("0.9 data needs recovery first")]
    StateRecovered,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error("cannot read 0.4 data")]
    Io,
}

/// Why one profile stayed behind.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NotMigrated {
    #[error(transparent)]
    Profile(#[from] SkipReason),
    #[error("system vault is locked or unavailable; unlock it and retry")]
    VaultLocked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// The 0.4 profile name; it was public data in 0.4 as well.
    pub name: String,
    pub reason: NotMigrated,
}

/// What the user sees after the migration.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    pub migrated: usize,
    pub already_present: usize,
    pub skipped: Vec<Skipped>,
    pub damaged_profiles: usize,
    /// Number of source subscriptions, including unreadable ones.
    pub subscriptions: usize,
    pub chains: usize,
    pub language: Option<String>,
}

impl Report {
    /// A locked vault can be retried; the marker is written only when it is not needed.
    pub fn retry_possible(&self) -> bool {
        self.skipped
            .iter()
            .any(|s| s.reason == NotMigrated::VaultLocked)
    }
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, MigrationError> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(MigrationError::Io),
    }
}

/// Whether the one-time migration may still run.
pub fn pending(store: &Store, legacy: &Path) -> bool {
    let marker = store.directory().join(MARKER);
    legacy.join("profiles.json").exists()
        && (!marker.exists() || fs::read(marker).is_ok_and(|bytes| bytes == b"1\n"))
}

/// Probe the default 0.4 directory without opening either keyring.
pub fn pending_local(store: &Store) -> bool {
    bydlo_platform::legacy04::data_directory().is_some_and(|dir| pending(store, &dir))
}

/// Called only after the user confirms the desktop prompt.
pub fn migrate_local(store: &Store) -> Result<Report, MigrationError> {
    let dir = bydlo_platform::legacy04::data_directory().ok_or(MigrationError::NoLegacyData)?;
    let secrets = bydlo_platform::legacy04::secrets(dir.clone());
    migrate(store, bydlo_platform::OsKeyring, &dir, &secrets)
}

/// Copy 0.4 profiles from `legacy` into `store`.
pub fn migrate<K: KeyStore>(
    store: &Store,
    keys: K,
    legacy: &Path,
    secrets: &impl LegacySecrets,
) -> Result<Report, MigrationError> {
    let marker = read_optional(&store.directory().join(MARKER))?;
    let upgrade = marker.as_deref() == Some(b"1\n");
    if marker.is_some() && !upgrade {
        return Err(MigrationError::AlreadyDone);
    }
    let bytes =
        read_optional(&legacy.join("profiles.json"))?.ok_or(MigrationError::NoLegacyData)?;
    let document = legacy04::parse_document(&bytes).map_err(|e| match e {
        DocumentError::NewerVersion => MigrationError::NewerVersion,
        DocumentError::Damaged => MigrationError::Damaged,
    })?;
    let mut inputs = Vec::new();
    let mut report = Report {
        damaged_profiles: document.damaged_profiles,
        subscriptions: document.subscriptions,
        chains: document.chains,
        ..Report::default()
    };
    let mut feeds = Vec::new();
    if !upgrade {
        for (id, name) in &document.feeds {
            let url = match secrets.load(&format!("subscription:{id}")) {
                Ok(Some(values)) => values.get("url").cloned(),
                Err(LegacySecretError::Unavailable) => {
                    report.skipped.push(Skipped {
                        name: name.clone(),
                        reason: NotMigrated::VaultLocked,
                    });
                    continue;
                }
                _ => None,
            };
            if let Some(address) =
                url.filter(|address| bydlo_core::transfer::valid_feed(name, address))
            {
                feeds.push((
                    *id,
                    crate::vault::Feed {
                        name: name.clone(),
                        address,
                        members: Vec::new(),
                    },
                ));
            } else {
                report.skipped.push(Skipped {
                    name: name.clone(),
                    reason: SkipReason::Secrets.into(),
                });
            }
        }
    }
    for legacy_profile in &document.profiles {
        if upgrade && !legacy_profile.previously_unsupported() {
            continue;
        }
        let id = legacy_profile.id.to_string();

        let skip = |reason: NotMigrated| Skipped {
            name: legacy_profile.name.clone(),
            reason,
        };
        let values = match secrets.load(&id) {
            Ok(values) => values.unwrap_or_default(),
            Err(LegacySecretError::Unavailable) => {
                report.skipped.push(skip(NotMigrated::VaultLocked));
                continue;
            }
            Err(LegacySecretError::Damaged) => {
                report.skipped.push(skip(SkipReason::Secrets.into()));
                continue;
            }
        };
        match legacy_profile.convert(&values) {
            Ok(imported) => {
                if let Some((_, feed)) = feeds
                    .iter_mut()
                    .find(|(source, _)| Some(*source) == legacy_profile.subscription_id)
                {
                    feed.members.push(id.clone());
                }
                inputs.push((id, imported));
            }
            Err(reason) => report.skipped.push(skip(reason.into())),
        }
    }
    let _guard = writer_lock(store.directory()).map_err(StoreError::Io)?;
    if read_optional(&store.directory().join(MARKER))? != marker {
        return Err(MigrationError::AlreadyDone);
    }
    let Loaded::Current(mut state) = store.load_locked()? else {
        return Err(MigrationError::StateRecovered);
    };
    #[cfg(target_os = "linux")]
    let keys = crate::profiles::key_file::select(store, keys, state.settings.linux_key_file);
    let vault = Vault::new(store, keys);
    if state.settings.language.is_none()
        && let Some(settings) = read_optional(&legacy.join("settings.json"))?
    {
        report.language = legacy04::language(&settings);
        state.settings.language = report.language.as_deref().and_then(Language::from_code);
    }
    let total = inputs.len();
    let feeds = feeds
        .into_iter()
        .map(|(_, feed)| feed)
        .filter(|feed| !feed.members.is_empty())
        .collect::<Vec<_>>();
    inputs.sort_by_key(|(id, _)| feeds.iter().position(|f| f.members.contains(id)));
    report.migrated = vault.migrate_locked(inputs, feeds, &mut state.profiles)?;
    report.already_present = total - report.migrated;
    store.save_migration_locked(&state)?;
    if !report.retry_possible() {
        atomic(&store.directory().join(MARKER), b"2\n").map_err(StoreError::from)?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests;
