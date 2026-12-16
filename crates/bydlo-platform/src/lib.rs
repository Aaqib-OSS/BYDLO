//! OS services used by the runtime. User proxy access is guarded by the runtime.
use std::path::PathBuf;

pub mod autostart;
pub mod legacy04;

const DESKTOP_ID: &str = "org.bydlo.desktop";

#[cfg(any(target_os = "macos", test))]
fn mac_library(home: &std::path::Path) -> Option<PathBuf> {
    home.is_absolute().then(|| home.join("Library"))
}

#[cfg(any(target_os = "macos", test))]
fn mac_data(home: &std::path::Path) -> Option<PathBuf> {
    // Preserve the ProjectDirs name used by existing installations.
    Some(
        mac_library(home)?
            .join("Application Support")
            .join("org.BYDLO.BYDLO"),
    )
}

/// Linux desktop sessions must run as the user, including under Wayland and X11.
/// Use the effective identity, independent of inherited sudo or display variables.
pub fn is_linux_root() -> bool {
    #[cfg(target_os = "linux")]
    {
        rustix::process::geteuid().is_root()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

pub fn data_directory() -> Option<PathBuf> {
    resolve_data(std::env::var_os("BYDLO_DATA_DIR"), || {
        #[cfg(target_os = "macos")]
        {
            mac_data(directories::BaseDirs::new()?.home_dir())
        }
        #[cfg(not(target_os = "macos"))]
        directories::ProjectDirs::from("org", "BYDLO", "BYDLO")
            .map(|dirs| dirs.data_local_dir().to_owned())
    })
}
fn resolve_data(
    dir: Option<std::ffi::OsString>,
    default: impl FnOnce() -> Option<PathBuf>,
) -> Option<PathBuf> {
    if let Some(dir) = dir.filter(|s| !s.is_empty()) {
        return Some(dir.into());
    }
    default()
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
    keyring::Entry::new(DESKTOP_ID, "vault-v1").map_err(|_| KeyringUnavailable)
}
impl KeyStore for OsKeyring {
    fn load(&self) -> Result<Option<Vec<u8>>, KeyringUnavailable> {
        read_key(&entry()?)
    }
    fn save(&self, key: &[u8]) -> Result<(), KeyringUnavailable> {
        write_key(&entry()?, key)
    }
}
fn read_key(entry: &keyring::Entry) -> Result<Option<Vec<u8>>, KeyringUnavailable> {
    match entry.get_secret() {
        Ok(bytes) if bytes.len() == 32 => Ok(Some(bytes)),
        Ok(mut bytes) => {
            use zeroize::Zeroize;
            bytes.zeroize();
            Err(KeyringUnavailable)
        }
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(_) => Err(KeyringUnavailable),
    }
}
fn write_key(entry: &keyring::Entry, key: &[u8]) -> Result<(), KeyringUnavailable> {
    if key.len() != 32 {
        return Err(KeyringUnavailable);
    }
    entry.set_secret(key).map_err(|_| KeyringUnavailable)
}

#[cfg(unix)]
mod key_file;
#[cfg(unix)]
pub use key_file::OwnerKeyFile;

#[cfg(windows)]
pub mod user_proxy;

#[cfg(any(target_os = "linux", test))]
pub mod desktop_proxy;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn data_override_is_lossless_and_empty_uses_local_default() {
        let path = PathBuf::from(r"D:\Данные пользователя\BYDLO");
        assert_eq!(
            resolve_data(Some(path.clone().into_os_string()), || panic!()),
            Some(path.clone())
        );
        assert_eq!(
            resolve_data(Some(Default::default()), || Some(path.clone())),
            Some(path)
        );
        assert_eq!(resolve_data(None, || None), None);
    }
    #[test]
    fn mac_data_is_separate_from_legacy_and_requires_an_absolute_home() {
        let home = tempfile::tempdir().unwrap();
        let data = mac_data(home.path()).unwrap();
        assert_eq!(
            data,
            home.path()
                .join("Library/Application Support/org.BYDLO.BYDLO")
        );
        assert_ne!(data, home.path().join("Library/Application Support/BYDLO"));
        assert!(mac_data(std::path::Path::new("relative")).is_none());
        assert!(!data.exists());
    }

    #[test]
    fn credential_round_trip_never_replaces_key_with_invalid_bytes() {
        let mock = keyring::mock::default_credential_builder()
            .build(None, "test", "test")
            .unwrap();
        let entry = keyring::Entry::new_with_credential(mock);
        assert!(read_key(&entry).unwrap().is_none());
        entry.set_secret(&[7; 31]).unwrap();
        assert!(read_key(&entry).is_err());
        assert_eq!(entry.get_secret().unwrap(), vec![7; 31]);
        let key = [0xff; 32];
        write_key(&entry, &key).unwrap();
        assert!(write_key(&entry, &[0; 31]).is_err());
        assert_eq!(read_key(&entry).unwrap().unwrap(), key);
        entry.delete_credential().unwrap();
        assert!(read_key(&entry).unwrap().is_none());
    }
}
