//! Read-only access to BYDLO 0.4 data for the one-time migration. Nothing here writes,
//! moves or deletes 0.4 files or system vault entries.
//!
//! 0.4 kept one encrypted file per secret id in `<data>/secrets/<sha256(id)[..32]>.bin`:
//! DPAPI (current user, fixed entropy) on Windows; AES-256-GCM with `master.key` elsewhere,
//! where the file may only mark that the value moved to the Keychain or Secret Service.
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

/// 0.4 markers inside a fallback file (see 0.4 `MigratingSecretStore`).
const DELETED_KEY: &str = "\0bydlo-deleted";
const REMOTE_KEY: &str = "\0bydlo-system";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacySecretError {
    /// The vault is locked, absent or refused access; retrying later may work.
    Unavailable,
    /// The stored value cannot be decrypted or parsed.
    Damaged,
}

/// Plain values of one 0.4 profile. Callers drop them right after conversion.
pub type Values = BTreeMap<String, String>;

pub trait LegacySecrets {
    fn load(&self, id: &str) -> Result<Option<Values>, LegacySecretError>;
}

/// The default 0.4 data directory. Portable and `--data-dir` installs are not detected.
pub fn data_directory() -> Option<PathBuf> {
    let base = directories::BaseDirs::new()?;
    if cfg!(windows) {
        Some(base.data_local_dir().join("BYDLO"))
    } else if cfg!(target_os = "macos") {
        Some(base.home_dir().join("Library/Application Support/BYDLO"))
    } else {
        Some(base.data_dir().join("bydlo"))
    }
}

pub fn secret_file(dir: &Path, id: &str) -> PathBuf {
    let hash = Sha256::digest(id.as_bytes());
    let name: String = hash[..16].iter().map(|b| format!("{b:02x}")).collect();
    dir.join("secrets").join(format!("{name}.bin"))
}

fn read(path: &Path) -> Result<Option<Vec<u8>>, LegacySecretError> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(LegacySecretError::Unavailable),
    }
}

fn parse(json: &[u8]) -> Result<Values, LegacySecretError> {
    serde_json::from_slice(json).map_err(|_| LegacySecretError::Damaged)
}

/// AES-256-GCM file: 12-byte nonce, 16-byte tag, then the ciphertext.
pub fn decrypt_aes_file(key: &[u8], data: &[u8]) -> Result<Values, LegacySecretError> {
    use aes_gcm::{Aes256Gcm, KeyInit, aead::AeadInOut};
    if key.len() != 32 || data.len() < 28 {
        return Err(LegacySecretError::Damaged);
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| LegacySecretError::Damaged)?;
    let (nonce, rest) = data.split_at(12);
    let (tag, body) = rest.split_at(16);
    let mut plain = zeroize::Zeroizing::new(body.to_vec());
    cipher
        .decrypt_inout_detached(
            nonce.try_into().map_err(|_| LegacySecretError::Damaged)?,
            b"",
            plain.as_mut_slice().into(),
            tag.try_into().map_err(|_| LegacySecretError::Damaged)?,
        )
        .map_err(|_| LegacySecretError::Damaged)?;
    parse(&plain)
}

/// A system vault entry of 0.4 (Keychain or Secret Service), JSON of the values.
pub trait SystemVault {
    fn read(&self, scope: &str, id: &str) -> Result<Option<String>, LegacySecretError>;
}

/// `BYDLO-<sha256 of the full data path>`, the vault scope 0.4 used.
pub fn vault_scope(dir: &Path) -> String {
    let hash = Sha256::digest(dir.to_string_lossy().as_bytes());
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    format!("BYDLO-{hex}")
}

/// macOS and Linux: the AES fallback file, then the system vault it points to.
#[derive(Debug)]
pub struct PortableSecrets<V> {
    pub dir: PathBuf,
    pub vault: Option<V>,
}

impl<V: SystemVault> LegacySecrets for PortableSecrets<V> {
    fn load(&self, id: &str) -> Result<Option<Values>, LegacySecretError> {
        let file = match read(&secret_file(&self.dir, id))? {
            Some(data) => {
                let key = read(&self.dir.join("secrets").join("master.key"))?
                    .ok_or(LegacySecretError::Damaged)?;
                Some(decrypt_aes_file(&key, &data)?)
            }
            None => None,
        };
        let file = file.unwrap_or_default();
        if file.contains_key(DELETED_KEY) {
            return Ok(None);
        }
        let remote = file.contains_key(REMOTE_KEY);
        if !file.is_empty() && !remote {
            return Ok(Some(file));
        }
        let Some(vault) = &self.vault else {
            return if remote {
                Err(LegacySecretError::Unavailable)
            } else {
                Ok(None)
            };
        };
        match vault.read(&vault_scope(&self.dir), id)? {
            Some(json) => parse(json.as_bytes()).map(Some),
            None if remote => Err(LegacySecretError::Damaged),
            None => Ok(None),
        }
    }
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
pub struct Keychain;

#[cfg(target_os = "macos")]
impl SystemVault for Keychain {
    fn read(&self, scope: &str, id: &str) -> Result<Option<String>, LegacySecretError> {
        let entry = keyring::Entry::new(scope, id).map_err(|_| LegacySecretError::Unavailable)?;
        match entry.get_password() {
            Ok(value) => Ok(Some(value)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(keyring::Error::BadEncoding(_)) => Err(LegacySecretError::Damaged),
            Err(_) => Err(LegacySecretError::Unavailable),
        }
    }
}

/// libsecret items stored by 0.4 with no schema and one attribute.
#[cfg(all(unix, not(target_os = "macos")))]
#[derive(Debug)]
pub struct SecretService;

#[cfg(all(unix, not(target_os = "macos")))]
impl SystemVault for SecretService {
    fn read(&self, scope: &str, id: &str) -> Result<Option<String>, LegacySecretError> {
        use dbus_secret_service::{EncryptionType, SecretService as Service};
        let service =
            Service::connect(EncryptionType::Dh).map_err(|_| LegacySecretError::Unavailable)?;
        let value = format!("{scope}:{id}");
        let attributes = std::collections::HashMap::from([("bydlo-secret-id", value.as_str())]);
        let found = service
            .search_items(attributes)
            .map_err(|_| LegacySecretError::Unavailable)?;
        let item = match (found.unlocked.first(), found.locked.first()) {
            (Some(item), _) => item,
            (None, Some(item)) => {
                item.unlock().map_err(|_| LegacySecretError::Unavailable)?;
                item
            }
            (None, None) => return Ok(None),
        };
        let bytes = item
            .get_secret()
            .map_err(|_| LegacySecretError::Unavailable)?;
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| LegacySecretError::Damaged)
    }
}

/// Windows: DPAPI files bound to the current user.
#[cfg(windows)]
#[derive(Debug)]
pub struct DpapiSecrets {
    pub dir: PathBuf,
}

#[cfg(windows)]
impl LegacySecrets for DpapiSecrets {
    fn load(&self, id: &str) -> Result<Option<Values>, LegacySecretError> {
        let Some(data) = read(&secret_file(&self.dir, id))? else {
            return Ok(None);
        };
        let plain = dpapi::unprotect(&data, b"BYDLO.secrets.v1")?;
        parse(&plain).map(Some)
    }
}

#[cfg(windows)]
mod dpapi;

/// The 0.4 secret reader for this OS.
#[cfg(windows)]
pub fn secrets(dir: PathBuf) -> impl LegacySecrets {
    DpapiSecrets { dir }
}

#[cfg(target_os = "macos")]
pub fn secrets(dir: PathBuf) -> impl LegacySecrets {
    PortableSecrets {
        dir,
        vault: Some(Keychain),
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn secrets(dir: PathBuf) -> impl LegacySecrets {
    PortableSecrets {
        dir,
        vault: Some(SecretService),
    }
}

#[cfg(test)]
mod tests;
