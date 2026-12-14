use super::*;
use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};
use std::cell::Cell;

const KEY: [u8; 32] = [7; 32];

fn encrypt(json: &str) -> Vec<u8> {
    let nonce = [3u8; 12];
    let sealed = Aes256Gcm::new_from_slice(&KEY)
        .unwrap()
        .encrypt((&nonce).into(), json.as_bytes())
        .unwrap();
    // aes-gcm appends the tag; 0.4 stores nonce, tag, ciphertext.
    let (body, tag) = sealed.split_at(sealed.len() - 16);
    [&nonce[..], tag, body].concat()
}

fn store(dir: &Path, id: &str, json: &str) {
    let path = secret_file(dir, id);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(dir.join("secrets/master.key"), KEY).unwrap();
    fs::write(path, encrypt(json)).unwrap();
}

struct FakeVault {
    value: Result<Option<String>, LegacySecretError>,
    calls: Cell<usize>,
}

impl SystemVault for FakeVault {
    fn read(&self, scope: &str, id: &str) -> Result<Option<String>, LegacySecretError> {
        assert!(scope.starts_with("BYDLO-") && scope.len() == 70);
        assert_eq!(id, "p1");
        self.calls.set(self.calls.get() + 1);
        self.value.clone()
    }
}

fn vault(value: Result<Option<String>, LegacySecretError>) -> Option<FakeVault> {
    Some(FakeVault {
        value,
        calls: Cell::new(0),
    })
}

#[test]
fn file_names_match_0_4() {
    // First 32 hex chars of SHA-256("abc").
    assert!(
        secret_file(Path::new("d"), "abc")
            .ends_with("secrets/ba7816bf8f01cfea414140de5dae2223.bin")
    );
}

#[test]
fn local_file_values_are_returned_without_touching_the_vault() {
    let dir = tempfile::tempdir().unwrap();
    store(dir.path(), "p1", r#"{"uuid":"u"}"#);
    let secrets = PortableSecrets {
        dir: dir.path().to_owned(),
        vault: vault(Ok(None)),
    };
    let values = secrets.load("p1").unwrap().unwrap();
    assert_eq!(values["uuid"], "u");
    assert_eq!(secrets.vault.as_ref().unwrap().calls.get(), 0);
}

#[test]
fn remote_marker_reads_the_system_vault() {
    let dir = tempfile::tempdir().unwrap();
    store(dir.path(), "p1", "{\"\\u0000bydlo-system\":\"1\"}");
    let secrets = PortableSecrets {
        dir: dir.path().to_owned(),
        vault: vault(Ok(Some(r#"{"password":"pw"}"#.into()))),
    };
    assert_eq!(secrets.load("p1").unwrap().unwrap()["password"], "pw");

    let locked = PortableSecrets {
        dir: dir.path().to_owned(),
        vault: vault(Err(LegacySecretError::Unavailable)),
    };
    assert_eq!(locked.load("p1"), Err(LegacySecretError::Unavailable));
    let lost = PortableSecrets {
        dir: dir.path().to_owned(),
        vault: vault(Ok(None)),
    };
    assert_eq!(lost.load("p1"), Err(LegacySecretError::Damaged));
}

#[test]
fn deleted_missing_and_damaged_files() {
    let dir = tempfile::tempdir().unwrap();
    store(dir.path(), "p1", "{\"\\u0000bydlo-deleted\":\"1\"}");
    let secrets = PortableSecrets {
        dir: dir.path().to_owned(),
        vault: vault(Ok(Some("{}".into()))),
    };
    assert_eq!(secrets.load("p1"), Ok(None));
    assert_eq!(secrets.vault.as_ref().unwrap().calls.get(), 0);

    let empty = tempfile::tempdir().unwrap();
    let secrets = PortableSecrets::<FakeVault> {
        dir: empty.path().to_owned(),
        vault: None,
    };
    assert_eq!(secrets.load("p1"), Ok(None));

    let mut data = encrypt(r#"{"uuid":"u"}"#);
    data[20] ^= 1;
    assert_eq!(
        decrypt_aes_file(&KEY, &data),
        Err(LegacySecretError::Damaged)
    );
    assert_eq!(
        decrypt_aes_file(&KEY, b"short"),
        Err(LegacySecretError::Damaged)
    );
}

#[cfg(windows)]
#[test]
#[allow(unsafe_code)]
fn dpapi_files_written_like_0_4_are_read() {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{CRYPT_INTEGER_BLOB, CryptProtectData},
    };
    let plain = br#"{"uuid":"u"}"#;
    let entropy = b"BYDLO.secrets.v1";
    let input = CRYPT_INTEGER_BLOB {
        cbData: plain.len() as u32,
        pbData: plain.as_ptr().cast_mut(),
    };
    let extra = CRYPT_INTEGER_BLOB {
        cbData: entropy.len() as u32,
        pbData: entropy.as_ptr().cast_mut(),
    };
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: test-only call with live input buffers; the output is freed below.
    let sealed = unsafe {
        assert_ne!(
            CryptProtectData(
                &input,
                std::ptr::null(),
                &extra,
                std::ptr::null(),
                std::ptr::null(),
                0,
                &mut out
            ),
            0
        );
        let bytes = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData.cast());
        bytes
    };
    let dir = tempfile::tempdir().unwrap();
    let path = secret_file(dir.path(), "p1");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, sealed).unwrap();
    let secrets = DpapiSecrets {
        dir: dir.path().to_owned(),
    };
    assert_eq!(secrets.load("p1").unwrap().unwrap()["uuid"], "u");
    assert_eq!(secrets.load("other"), Ok(None));
    fs::write(&path, b"garbage").unwrap();
    assert_eq!(secrets.load("p1"), Err(LegacySecretError::Damaged));
}
