//! Explicit opt-in only. Never fall back automatically from an unavailable keyring.
use super::{KeyStore, KeyringUnavailable};
use rustix::fs::{Mode, OFlags, open};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::PathBuf,
};

#[derive(Debug)]
pub struct OwnerKeyFile(pub PathBuf);

impl KeyStore for OwnerKeyFile {
    fn load(&self) -> Result<Option<Vec<u8>>, KeyringUnavailable> {
        let fd = match open(
            &self.0,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(_) => return Err(KeyringUnavailable),
        };
        let mut file = File::from(fd);
        let info = file.metadata().map_err(|_| KeyringUnavailable)?;
        if !info.is_file()
            || info.uid() != rustix::process::geteuid().as_raw()
            || info.mode() & 0o077 != 0
            || info.nlink() != 1
            || info.len() != 32
        {
            return Err(KeyringUnavailable);
        }
        let mut key = vec![0; 32];
        file.read_exact(&mut key).map_err(|_| KeyringUnavailable)?;
        Ok(Some(key))
    }
    fn save(&self, key: &[u8]) -> Result<(), KeyringUnavailable> {
        if key.len() != 32 {
            return Err(KeyringUnavailable);
        }
        let parent = self.0.parent().ok_or(KeyringUnavailable)?;
        let mut file = tempfile::NamedTempFile::new_in(parent).map_err(|_| KeyringUnavailable)?;
        file.write_all(key).map_err(|_| KeyringUnavailable)?;
        file.as_file().sync_all().map_err(|_| KeyringUnavailable)?;
        file.persist_noclobber(&self.0)
            .map_err(|_| KeyringUnavailable)?;
        File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| KeyringUnavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    #[test]
    fn refuses_shared_keys_and_links() {
        let dir = tempfile::tempdir().unwrap();
        let key = OwnerKeyFile(dir.path().join("key"));
        assert!(key.load().unwrap().is_none());
        key.save(&[1; 32]).unwrap();
        assert_eq!(key.load().unwrap(), Some(vec![1; 32]));
        assert!(key.save(&[2; 32]).is_err());
        let link = OwnerKeyFile(dir.path().join("alias"));
        symlink(&key.0, &link.0).unwrap();
        assert!(link.load().is_err());
        std::fs::set_permissions(&key.0, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(key.load().is_err());
    }
}
