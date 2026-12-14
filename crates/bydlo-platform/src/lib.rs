//! OS services used by the runtime. User proxy access is guarded by the runtime.
use std::path::PathBuf;

pub mod autostart;
pub mod legacy04;

pub fn data_directory() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("BYDLO_DATA_DIR").filter(|s| !s.is_empty()) {
        return Some(dir.into());
    }
    directories::ProjectDirs::from("org", "BYDLO", "BYDLO")
        .map(|dirs| dirs.data_local_dir().to_owned())
}

#[derive(Debug, Clone, Copy)]
pub struct KeyringUnavailable;

/// A missing entry is different from a locked, inaccessible or broken backend.
pub trait KeyStore {
    fn load(&self) -> Result<Option<Vec<u8>>, KeyringUnavailable>;
    fn save(&self, key: &[u8]) -> Result<(), KeyringUnavailable>;
}

#[derive(Debug)]
pub struct OsKeyring;
fn entry() -> Result<keyring::Entry, KeyringUnavailable> {
    keyring::Entry::new("org.bydlo.desktop", "vault-v1").map_err(|_| KeyringUnavailable)
}
impl KeyStore for OsKeyring {
    fn load(&self) -> Result<Option<Vec<u8>>, KeyringUnavailable> {
        match entry()?.get_secret() {
            Ok(bytes) => Ok(Some(bytes)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(KeyringUnavailable),
        }
    }
    fn save(&self, key: &[u8]) -> Result<(), KeyringUnavailable> {
        entry()?.set_secret(key).map_err(|_| KeyringUnavailable)
    }
}

#[cfg(unix)]
mod key_file;
#[cfg(unix)]
pub use key_file::OwnerKeyFile;

#[cfg(windows)]
pub mod user_proxy;
