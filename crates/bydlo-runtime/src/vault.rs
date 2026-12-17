//! Authenticated envelope. The operating system only stores the 32-byte key.
use crate::storage::{SavedProfile, Store, atomic};
use bydlo_core::profile::{Credentials, ImportedProfile, Profile, Secret};
use bydlo_platform::{KeyStore, OsKeyring};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io, path::PathBuf};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8] = b"BYDLO-vault-1";
const NONCE: usize = 24;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VaultError {
    #[error("OS keyring unavailable; unlock or configure the system keyring")]
    Keyring,
    #[error("missing or invalid key for existing vault")]
    MissingKey,
    #[error("cannot authenticate vault")]
    Invalid,
    #[error("cannot access vault")]
    Io,
    #[error("secure randomness unavailable")]
    Random,
}
#[allow(missing_debug_implementations)]
pub struct Vault<K = OsKeyring> {
    path: PathBuf,
    keys: K,
}

impl Vault {
    pub fn system(store: &Store) -> Self {
        Self::new(store, OsKeyring)
    }
}
impl<K: KeyStore> Vault<K> {
    pub fn new(store: &Store, keys: K) -> Self {
        Self {
            path: store.directory().join("secrets.bin"),
            keys,
        }
    }
    fn cipher(&self, create: bool) -> Result<XChaCha20Poly1305, VaultError> {
        let key = match self.keys.load().map_err(|_| VaultError::Keyring)? {
            Some(bytes) => Zeroizing::new(bytes),
            None if create => {
                let mut key = Zeroizing::new(vec![0; 32]);
                getrandom::fill(&mut key).map_err(|_| VaultError::Random)?;
                self.keys.save(&key).map_err(|_| VaultError::Keyring)?;
                key
            }
            None => return Err(VaultError::MissingKey),
        };
        XChaCha20Poly1305::new_from_slice(&key).map_err(|_| VaultError::MissingKey)
    }
    fn decrypt(cipher: &XChaCha20Poly1305, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let (nonce, msg) = bytes
            .strip_prefix(MAGIC)
            .and_then(|b| b.split_at_checked(NONCE))
            .ok_or(VaultError::Invalid)?;
        cipher
            .decrypt(
                nonce.try_into().map_err(|_| VaultError::Invalid)?,
                Payload { msg, aad: MAGIC },
            )
            .map(Zeroizing::new)
            .map_err(|_| VaultError::Invalid)
    }
    pub fn read(&self) -> Result<Secret<Zeroizing<Vec<u8>>>, VaultError> {
        let bytes = fs::read(&self.path).map_err(|_| VaultError::Io)?;
        Self::decrypt(&self.cipher(false)?, &bytes).map(Secret::new)
    }
    pub fn write(&self, data: &Secret<impl AsRef<[u8]>>) -> Result<(), VaultError> {
        let _lock = crate::storage::writer_lock(self.path.parent().ok_or(VaultError::Io)?)
            .map_err(|_| VaultError::Io)?;
        self.write_locked(data)
    }
    fn write_locked(&self, data: &Secret<impl AsRef<[u8]>>) -> Result<(), VaultError> {
        let old = match fs::read(&self.path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(_) => return Err(VaultError::Io),
        };
        let cipher = self.cipher(old.is_none())?;
        if let Some(bytes) = old {
            Self::decrypt(&cipher, &bytes)?;
        }
        let mut nonce = [0u8; NONCE];
        getrandom::fill(&mut nonce).map_err(|_| VaultError::Random)?;
        let encrypted = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: data.expose().as_ref(),
                    aad: MAGIC,
                },
            )
            .map_err(|_| VaultError::Invalid)?;
        atomic(&self.path, &[MAGIC, &nonce, &encrypted].concat()).map_err(|_| VaultError::Io)
    }
}

// Private wire format. Never enable serde on Secret or Credentials themselves.
#[derive(Deserialize, Serialize)]
enum Auth {
    Anonymous,
    Login(String, String),
    Password(String),
    Uuid(String),
    Tuic(String, String),
    OpenVpn(String),
    AmneziaWg(String),
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    binding: Profile,
    auth: Auth,
    options: Vec<(String, String)>,
}
impl Drop for Record {
    fn drop(&mut self) {
        match &mut self.auth {
            Auth::Anonymous => (),
            Auth::Login(a, b) | Auth::Tuic(a, b) => {
                a.zeroize();
                b.zeroize()
            }
            Auth::Password(s) | Auth::Uuid(s) | Auth::OpenVpn(s) | Auth::AmneziaWg(s) => {
                s.zeroize()
            }
        }
        for (k, v) in &mut self.options {
            k.zeroize();
            v.zeroize()
        }
    }
}
impl Record {
    fn new(input: &ImportedProfile) -> Self {
        let auth = match &input.credentials {
            Credentials::Anonymous => Auth::Anonymous,
            Credentials::Login { username, password } => {
                Auth::Login(username.expose().clone(), password.expose().clone())
            }
            Credentials::Password(s) => Auth::Password(s.expose().clone()),
            Credentials::Uuid(id) => Auth::Uuid(id.expose().to_string()),
            Credentials::Tuic { uuid, password } => {
                Auth::Tuic(uuid.expose().to_string(), password.expose().clone())
            }
            Credentials::AmneziaWg(config) => Auth::AmneziaWg(config.expose().clone()),
            Credentials::OpenVpn(config) => Auth::OpenVpn(config.expose().clone()),
        };
        let mut binding = input.profile.clone();
        binding.name = None;
        Self {
            binding,
            auth,
            options: input.options.expose().clone(),
        }
    }
    fn unlock(&self, profile: &Profile) -> Result<ImportedProfile, VaultError> {
        // Renaming is harmless. Never send credentials to a modified endpoint.
        let mut binding = profile.clone();
        binding.name = None;
        if binding != self.binding {
            return Err(VaultError::Invalid);
        }
        let credentials = match &self.auth {
            Auth::Anonymous => Credentials::Anonymous,
            Auth::Login(user, pw) => Credentials::Login {
                username: Secret::new(user.clone()),
                password: Secret::new(pw.clone()),
            },
            Auth::Password(pw) => Credentials::Password(Secret::new(pw.clone())),
            Auth::Uuid(id) => {
                Credentials::Uuid(Secret::new(id.parse().map_err(|_| VaultError::Invalid)?))
            }
            Auth::Tuic(id, pw) => Credentials::Tuic {
                uuid: Secret::new(id.parse().map_err(|_| VaultError::Invalid)?),
                password: Secret::new(pw.clone()),
            },
            Auth::AmneziaWg(config) => Credentials::AmneziaWg(Secret::new(config.clone())),
            Auth::OpenVpn(config) => Credentials::OpenVpn(Secret::new(config.clone())),
        };
        Ok(ImportedProfile {
            profile: profile.clone(),
            credentials,
            options: Secret::new(self.options.clone()),
        })
    }
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profiles {
    profiles_v1: BTreeMap<String, Record>,
}
impl<K: KeyStore> Vault<K> {
    fn profiles(&self) -> Result<Profiles, VaultError> {
        let data = self.read()?;
        serde_json::from_slice(data.expose()).map_err(|_| VaultError::Invalid)
    }
    fn profiles_or_default(&self) -> Result<Profiles, VaultError> {
        if self.path.try_exists().map_err(|_| VaultError::Io)? {
            self.profiles()
        } else {
            Ok(Profiles::default())
        }
    }

    // Only the desktop session uses it so far; the Android session will share it.
    #[cfg(not(target_os = "android"))]
    pub(crate) fn unlock_all(
        &self,
        saved: &[SavedProfile],
    ) -> Result<Vec<ImportedProfile>, VaultError> {
        if saved.is_empty() {
            return Ok(Vec::new());
        }
        let records = self.profiles()?;
        saved
            .iter()
            .map(|item| {
                records
                    .profiles_v1
                    .get(&item.id)
                    .ok_or(VaultError::Invalid)?
                    .unlock(&item.profile)
            })
            .collect()
    }

    /// One encryption for the entire import, under the public state's writer lock.
    // Only the desktop session uses it so far; the Android session will share it.
    #[cfg(not(target_os = "android"))]
    pub(crate) fn append_locked(
        &self,
        inputs: &[ImportedProfile],
    ) -> Result<Vec<SavedProfile>, VaultError> {
        let mut data = self.profiles_or_default()?;
        let mut saved = Vec::with_capacity(inputs.len());
        for input in inputs {
            let mut id = [0; 16];
            getrandom::fill(&mut id).map_err(|_| VaultError::Random)?;
            let id = format!("{:032x}", u128::from_le_bytes(id));
            saved.push(data.insert(id, input)?);
        }
        self.save_records(&data)?;
        Ok(saved)
    }

    fn save_records(&self, data: &Profiles) -> Result<(), VaultError> {
        let mut bytes = Zeroizing::new(Vec::new());
        serde_json::to_writer(&mut *bytes, data).map_err(|_| VaultError::Invalid)?;
        self.write_locked(&Secret::new(bytes))
    }

    /// Insert before publishing the public state. Never replace an existing ID:
    /// recovery of state.bak must still refer to the original credentials.
    pub fn insert_profile(
        &self,
        id: String,
        input: ImportedProfile,
    ) -> Result<SavedProfile, VaultError> {
        let _lock = crate::storage::writer_lock(self.path.parent().ok_or(VaultError::Io)?)
            .map_err(|_| VaultError::Io)?;
        let mut data = self.profiles_or_default()?;
        let saved = data.insert(id, &input)?;
        self.save_records(&data)?;
        Ok(saved)
    }
    pub fn unlock_profile(&self, saved: &SavedProfile) -> Result<ImportedProfile, VaultError> {
        self.profiles()?
            .profiles_v1
            .get(&saved.id)
            .ok_or(VaultError::Invalid)?
            .unlock(&saved.profile)
    }
}

impl Profiles {
    fn insert(&mut self, id: String, input: &ImportedProfile) -> Result<SavedProfile, VaultError> {
        if id.is_empty() || self.profiles_v1.contains_key(&id) {
            return Err(VaultError::Invalid);
        }
        self.profiles_v1.insert(id.clone(), Record::new(input));
        Ok(SavedProfile {
            id,
            profile: input.profile.clone(),
        })
    }
}
