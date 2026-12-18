//! Saved profiles: public fields in `state.json`, secrets in the vault (ADR-0005). Shared by
//! the desktop app and Android.
use crate::{
    storage::{Loaded, Store, StoreError, writer_lock},
    vault::{Vault, VaultError},
};
use bydlo_core::{
    import::Subscription,
    profile::{ImportedProfile, Protocol},
};
use std::sync::Arc;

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
pub struct Profiles(pub(crate) Vec<Arc<ImportedProfile>>);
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

    pub(crate) fn read_or_append(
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
}
