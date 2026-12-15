use super::*;
use bydlo_platform::{KeyringUnavailable, legacy04::Values};
use std::{cell::RefCell, collections::BTreeMap};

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

struct FakeSecrets(BTreeMap<String, Result<Option<Values>, LegacySecretError>>);
impl LegacySecrets for FakeSecrets {
    fn load(&self, id: &str) -> Result<Option<Values>, LegacySecretError> {
        self.0.get(id).cloned().unwrap_or(Ok(None))
    }
}

const VLESS: &str = "11111111-1111-1111-1111-111111111111";
const TROJAN: &str = "22222222-2222-2222-2222-222222222222";
const WG: &str = "33333333-3333-3333-3333-333333333333";
const LOCKED: &str = "44444444-4444-4444-4444-444444444444";

fn legacy_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let profile = |id: &str, name: &str, protocol: &str| {
        format!(
            r#"{{"Id":"{id}","Name":"{name}","Protocol":"{protocol}","Host":"example.org","Port":443,"Options":{{"security":"tls","sni":"example.org"}}}}"#
        )
    };
    let profiles = [
        profile(VLESS, "VLESS", "Vless"),
        profile(TROJAN, "Trojan", "Trojan"),
        profile(WG, "WG", "WireGuard"),
        profile(LOCKED, "Locked", "Trojan"),
    ]
    .join(",");
    fs::write(
        dir.path().join("profiles.json"),
        format!(r#"{{"Version":1,"Profiles":[{profiles}],"Subscriptions":[{{}}]}}"#),
    )
    .unwrap();
    fs::write(dir.path().join("settings.json"), r#"{"Language":"en"}"#).unwrap();
    dir
}

fn values(pairs: &[(&str, &str)]) -> Result<Option<Values>, LegacySecretError> {
    Ok(Some(
        pairs
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect(),
    ))
}

fn secrets(locked: bool) -> FakeSecrets {
    let mut map = BTreeMap::new();
    map.insert(VLESS.into(), values(&[("uuid", VLESS)]));
    map.insert(TROJAN.into(), values(&[("password", "pw")]));
    map.insert(
        LOCKED.into(),
        if locked {
            Err(LegacySecretError::Unavailable)
        } else {
            values(&[("password", "later")])
        },
    );
    FakeSecrets(map)
}

#[test]
fn profiles_and_language_are_copied_and_the_rest_reported() {
    let legacy = legacy_dir();
    let data = tempfile::tempdir().unwrap();
    let store = Store::at(data.path().into());
    let keys = Keys::default();
    let vault = Vault::new(&store, &keys);
    let before = fs::read(legacy.path().join("profiles.json")).unwrap();

    let report = migrate(&store, &vault, legacy.path(), &secrets(false)).unwrap();
    assert_eq!(report.migrated, 3);
    assert_eq!(report.subscriptions, 1);
    assert_eq!(report.language.as_deref(), Some("en"));
    assert_eq!(
        report.skipped,
        [Skipped {
            name: "WG".into(),
            reason: SkipReason::Protocol("WireGuard".into()).into()
        }]
    );
    let Loaded::Current(state) = store.load().unwrap() else {
        panic!("recovered");
    };
    assert_eq!(state.profiles.len(), 3);
    assert_eq!(store.settings().unwrap().language, Some(Language::En));
    let unlocked = vault.unlock_profile(&state.profiles[0]).unwrap();
    assert_eq!(unlocked.profile.host, "example.org");

    assert_eq!(
        fs::read(legacy.path().join("profiles.json")).unwrap(),
        before
    );
    assert!(!pending(&store, legacy.path()));
    assert!(matches!(
        migrate(&store, &vault, legacy.path(), &secrets(false)),
        Err(MigrationError::AlreadyDone)
    ));
}

#[test]
fn desktop_language_takes_precedence_over_legacy_04() {
    let legacy = legacy_dir();
    let data = tempfile::tempdir().unwrap();
    let store = Store::at(data.path().into());
    fs::write(data.path().join("desktop.json"), r#"{"english":false}"#).unwrap();
    let keys = Keys::default();
    let vault = Vault::new(&store, &keys);
    let report = migrate(&store, &vault, legacy.path(), &secrets(false)).unwrap();
    assert_eq!(report.language, None);
    assert_eq!(store.settings().unwrap().language, Some(Language::Ru));
}

#[test]
fn a_locked_vault_leaves_the_migration_retryable_without_duplicates() {
    let legacy = legacy_dir();
    let data = tempfile::tempdir().unwrap();
    let store = Store::at(data.path().into());
    let keys = Keys::default();
    let vault = Vault::new(&store, &keys);

    let report = migrate(&store, &vault, legacy.path(), &secrets(true)).unwrap();
    assert_eq!(report.migrated, 2);
    assert!(report.retry_possible());
    assert!(pending(&store, legacy.path()));

    let report = migrate(&store, &vault, legacy.path(), &secrets(false)).unwrap();
    assert_eq!(report.migrated, 1);
    assert_eq!(report.already_present, 2);
    assert!(!pending(&store, legacy.path()));
    let Loaded::Current(state) = store.load().unwrap() else {
        panic!("recovered");
    };
    assert_eq!(state.profiles.len(), 3);
}

#[test]
fn missing_damaged_and_newer_data_change_nothing() {
    let data = tempfile::tempdir().unwrap();
    let store = Store::at(data.path().into());
    let keys = Keys::default();
    let vault = Vault::new(&store, &keys);
    let legacy = tempfile::tempdir().unwrap();
    let run = || migrate(&store, &vault, legacy.path(), &secrets(false));

    assert!(matches!(run(), Err(MigrationError::NoLegacyData)));
    fs::write(legacy.path().join("profiles.json"), "{").unwrap();
    assert!(matches!(run(), Err(MigrationError::Damaged)));
    fs::write(legacy.path().join("profiles.json"), r#"{"Version":9}"#).unwrap();
    assert!(matches!(run(), Err(MigrationError::NewerVersion)));
    assert!(!data.path().join("state.json").exists());
    assert!(!data.path().join(MARKER).exists());
}
