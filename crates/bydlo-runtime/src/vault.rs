//! Authenticated envelope. The operating system only stores the 32-byte key.
use crate::storage::{Store, atomic};
use bydlo_core::profile::Secret;
use bydlo_platform::{KeyStore, OsKeyring};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, OsRng, Payload, rand_core::RngCore},
};
use std::{fs, io, path::PathBuf};
use thiserror::Error;
use zeroize::Zeroizing;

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
                OsRng
                    .try_fill_bytes(&mut key)
                    .map_err(|_| VaultError::Random)?;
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
            .decrypt(XNonce::from_slice(nonce), Payload { msg, aad: MAGIC })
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
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| VaultError::Random)?;
        let encrypted = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: data.expose().as_ref(),
                    aad: MAGIC,
                },
            )
            .map_err(|_| VaultError::Invalid)?;
        atomic(&self.path, &[MAGIC, &nonce, &encrypted].concat()).map_err(|_| VaultError::Io)
    }
}
