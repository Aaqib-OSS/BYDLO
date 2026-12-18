use super::*;
use bydlo_core::import::parse_subscription;
use bydlo_platform::KeyringUnavailable;
use std::cell::RefCell;

#[derive(Default)]
struct Keys(RefCell<Option<Vec<u8>>>);
impl KeyStore for &Keys {
    fn load(&self) -> Result<Option<Vec<u8>>, KeyringUnavailable> {
        Ok(self.0.borrow().clone())
    }
    fn save(&self, key: &[u8]) -> Result<(), KeyringUnavailable> {
        self.0.replace(Some(key.to_vec()));
        Ok(())
    }
}

const PASSWORD: &str = "transfer-password-1";
const SECRET: &str = "private-password";

fn password(text: &str) -> Secret<String> {
    Secret::new(text.into())
}

fn device(links: &str) -> (tempfile::TempDir, Store, Keys, Profiles) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path().into());
    let keys = Keys::default();
    let empty = Profiles::load_with(&store, &keys).unwrap();
    let profiles = if links.is_empty() {
        empty
    } else {
        empty
            .import_with(&store, &keys, parse_subscription(links).unwrap(), None)
            .unwrap()
            .0
    };
    (dir, store, keys, profiles)
}

#[test]
fn export_then_import_adds_profiles_once_on_another_device() {
    let (dir, store, keys, _) = device(&format!(
        "socks://alice:{SECRET}@example.org:1080#Home\ntrojan://{SECRET}@example.net:443#Work"
    ));
    let file = dir.path().join("all.bydlo");
    assert_eq!(
        export_with(&store, &keys, &file, &password(PASSWORD), true).unwrap(),
        2
    );
    let bytes = std::fs::read(&file).unwrap();
    let text = String::from_utf8_lossy(&bytes);
    assert!(!text.contains(SECRET) && !text.contains(PASSWORD) && !text.contains("alice"));

    // The second device already has one identical profile and one of its own.
    let (_other, store2, keys2, current) = device(&format!(
        "trojan://{SECRET}@example.net:443#Work\nsocks://example.com:1080#Mine"
    ));
    let contents = open(&file, &password(PASSWORD)).unwrap();
    let preview = contents.preview();
    assert_eq!(preview.profiles.len(), 2);
    assert!(preview.appearance);
    assert!(!format!("{preview:?}").contains(SECRET));
    let applied = apply_with(&store2, &keys2, &current, contents, None).unwrap();
    assert_eq!((applied.first, applied.added), (2, 1));
    let labels: Vec<_> = applied.profiles.labels().map(|(name, _)| name).collect();
    assert_eq!(labels, ["Work", "Mine", "Home"]);
    // Importing the same file again changes nothing.
    let again = open(&file, &password(PASSWORD)).unwrap();
    let applied = apply_with(&store2, &keys2, &applied.profiles, again, None).unwrap();
    assert_eq!(applied.added, 0);
    assert_eq!(
        Profiles::load_with(&store2, &keys2)
            .unwrap()
            .labels()
            .count(),
        3
    );
}

#[test]
fn wrong_password_or_damage_changes_nothing() {
    let (dir, store, keys, _) = device("socks://example.org:1080#Home");
    let file = dir.path().join("all.bydlo");
    export_with(&store, &keys, &file, &password(PASSWORD), false).unwrap();
    let error = open(&file, &password("wrong password")).err().unwrap();
    assert!(matches!(error, Error::Format(FormatError::Password)));
    assert!(!error.to_string().contains(PASSWORD));
    let mut bytes = std::fs::read(&file).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(&file, &bytes).unwrap();
    assert!(open(&file, &password(PASSWORD)).is_err());
    assert!(matches!(
        open(&dir.path().join("missing.bydlo"), &password(PASSWORD)),
        Err(Error::File)
    ));
}

#[test]
fn unreadable_secrets_abort_the_export_and_keep_the_old_file() {
    let (dir, store, keys, _) = device("socks://example.org:1080#Home");
    let file = dir.path().join("all.bydlo");
    std::fs::write(&file, b"previous export").unwrap();
    let key = keys.0.take();
    assert!(matches!(
        export_with(&store, &keys, &file, &password(PASSWORD), false),
        Err(Error::Profiles(_))
    ));
    keys.0.replace(key);
    assert!(matches!(
        export_with(&store, &keys, &file, &password("short"), false),
        Err(Error::Format(FormatError::WeakPassword))
    ));
    assert_eq!(std::fs::read(&file).unwrap(), b"previous export");
}

#[test]
fn appearance_round_trips_into_settings() {
    let settings = Settings {
        theme: Theme::Dark,
        accent: Accent::JADE,
        tinted: true,
        ..Settings::default()
    };
    let mut target = Settings::default();
    apply_appearance(&mut target, &appearance(&settings));
    assert_eq!(
        (target.theme, target.accent, target.tinted),
        (Theme::Dark, Accent::JADE, true)
    );
}
