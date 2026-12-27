use super::*;
use bydlo_platform::{KeyringUnavailable, legacy04::Values};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
};

#[derive(Default)]
struct Keys(RefCell<Option<Vec<u8>>>, Cell<usize>);
impl KeyStore for &Keys {
    fn load(&self) -> Result<Option<Vec<u8>>, KeyringUnavailable> {
        self.1.set(self.1.get() + 1);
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
    let before = fs::read(legacy.path().join("profiles.json")).unwrap();

    let report = migrate(&store, &keys, legacy.path(), &secrets(false)).unwrap();
    // An empty vault loads the key once per write, regardless of batch size.
    assert_eq!(keys.1.get(), 1);
    assert_eq!(report.migrated, 3);
    assert_eq!(report.subscriptions, 1);
    assert_eq!(report.language.as_deref(), Some("en"));
    assert_eq!(
        report.skipped,
        [Skipped {
            name: "WG".into(),
            reason: SkipReason::Secrets.into()
        }]
    );
    let Loaded::Current(state) = store.load().unwrap() else {
        panic!("recovered");
    };
    assert_eq!(state.profiles.len(), 3);
    assert_eq!(store.settings().unwrap().language, Some(Language::En));
    let unlocked = Vault::new(&store, &keys)
        .unlock_profile(&state.profiles[0])
        .unwrap();
    assert_eq!(unlocked.profile.host, "example.org");

    assert_eq!(
        fs::read(legacy.path().join("profiles.json")).unwrap(),
        before
    );
    assert!(!pending(&store, legacy.path()));
    assert!(matches!(
        migrate(&store, &keys, legacy.path(), &secrets(false)),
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
    let report = migrate(&store, &keys, legacy.path(), &secrets(false)).unwrap();
    assert_eq!(report.language, None);
    assert_eq!(store.settings().unwrap().language, Some(Language::Ru));
}

#[test]
fn a_locked_vault_leaves_the_migration_retryable_without_duplicates() {
    let legacy = legacy_dir();
    let data = tempfile::tempdir().unwrap();
    let store = Store::at(data.path().into());
    let keys = Keys::default();

    let report = migrate(&store, &keys, legacy.path(), &secrets(true)).unwrap();
    assert_eq!(report.migrated, 2);
    assert!(report.retry_possible());
    assert!(pending(&store, legacy.path()));

    let report = migrate(&store, &keys, legacy.path(), &secrets(false)).unwrap();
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
    let legacy = tempfile::tempdir().unwrap();
    let run = || migrate(&store, &keys, legacy.path(), &secrets(false));

    assert!(matches!(run(), Err(MigrationError::NoLegacyData)));
    fs::write(legacy.path().join("profiles.json"), "{").unwrap();
    assert!(matches!(run(), Err(MigrationError::Damaged)));
    fs::write(legacy.path().join("profiles.json"), r#"{"Version":9}"#).unwrap();
    assert!(matches!(run(), Err(MigrationError::NewerVersion)));
    assert!(!data.path().join("state.json").exists());
    assert!(!data.path().join(MARKER).exists());
}

#[test]
fn retry_after_failed_state_publication_reuses_only_matching_records() {
    let legacy = legacy_dir();
    let data = tempfile::tempdir().unwrap();
    let store = Store::at(data.path().into());
    let keys = Keys::default();
    let backup = data.path().join("state.bak");
    let state = data.path().join("state.json");
    let vault = data.path().join("secrets.bin");
    store.save(&crate::storage::State::default()).unwrap();
    let before = fs::read(&state).unwrap();
    // Block atomic replacement of the backup after secrets.bin has been written.
    fs::remove_file(&backup).unwrap();
    fs::create_dir(&backup).unwrap();
    let run = |source: &FakeSecrets| migrate(&store, &keys, legacy.path(), source);
    assert!(matches!(
        run(&secrets(false)),
        Err(MigrationError::Store(_))
    ));
    assert!(pending(&store, legacy.path()));
    let encrypted = fs::read(&vault).unwrap();
    fs::remove_dir(&backup).unwrap();

    let mut changed = secrets(false);
    changed
        .0
        .insert(TROJAN.into(), values(&[("password", "changed")]));
    assert!(matches!(
        run(&changed),
        Err(MigrationError::Vault(VaultError::Invalid))
    ));
    assert_eq!(fs::read(&state).unwrap(), before);
    assert_eq!(fs::read(&vault).unwrap(), encrypted);

    let report = run(&secrets(false)).unwrap();
    assert_eq!(report.migrated, 3);
    assert_eq!(fs::read(&vault).unwrap(), encrypted);
    let Loaded::Current(state) = store.load().unwrap() else {
        panic!("recovered")
    };
    assert_eq!(
        state
            .profiles
            .iter()
            .map(|p| p.id.as_str())
            .collect::<Vec<_>>(),
        [VLESS, TROJAN, LOCKED]
    );
    assert!(!pending(&store, legacy.path()));
}

#[test]
fn first_migration_resumes_after_backup_publication_only_for_the_expected_backup() {
    let legacy = legacy_dir();
    let data = tempfile::tempdir().unwrap();
    let mut store = Store::at(data.path().into());
    let keys = Keys::default();
    store.interrupt_after_backup = true;
    assert!(matches!(
        migrate(&store, &keys, legacy.path(), &secrets(false)),
        Err(MigrationError::Store(_))
    ));
    let primary = data.path().join("state.json");
    let backup = data.path().join("state.bak");
    let original = fs::read(&backup).unwrap();
    let encrypted = fs::read(data.path().join("secrets.bin")).unwrap();
    assert!(!primary.exists());
    assert!(pending(&store, legacy.path()));

    let store = Store::at(data.path().into());
    let retry = || migrate(&store, &keys, legacy.path(), &secrets(false));
    // A different but decodable backup, or a damaged primary, still needs consent.
    fs::write(&backup, [&original[..], b" "].concat()).unwrap();
    assert!(matches!(retry(), Err(MigrationError::StateRecovered)));
    assert!(!primary.exists());
    fs::write(&backup, &original).unwrap();
    fs::write(&primary, b"{").unwrap();
    assert!(matches!(retry(), Err(MigrationError::StateRecovered)));
    assert_eq!(fs::read(&primary).unwrap(), b"{");
    fs::remove_file(&primary).unwrap();

    let report = retry().unwrap();
    assert_eq!((report.migrated, report.already_present), (0, 3));
    assert_eq!(fs::read(primary).unwrap(), original);
    assert_eq!(
        fs::read(data.path().join("secrets.bin")).unwrap(),
        encrypted
    );
    assert!(!pending(&store, legacy.path()));
    assert!(!data.path().join("migration-0.4.pending").exists());
}

#[test]
fn legacy_subscription_address_is_only_in_the_vault() {
    let legacy = legacy_dir();
    let data = tempfile::tempdir().unwrap();
    let store = Store::at(data.path().into());
    let keys = Keys::default();
    let mut credentials = secrets(false);
    let path = legacy.path().join("profiles.json");
    let mut doc: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    doc["Subscriptions"] = serde_json::json!([{"Id":WG,"Name":"Example"}]);
    doc["Profiles"][0]["SubscriptionId"] = serde_json::json!(WG);
    fs::write(path, doc.to_string()).unwrap();
    let url = "https://feed.example/private-token";
    credentials
        .0
        .insert(format!("subscription:{WG}"), values(&[("url", url)]));
    migrate(&store, &keys, legacy.path(), &credentials).unwrap();
    let Loaded::Current(state) = store.load().unwrap() else {
        panic!("recovered")
    };
    let mut feeds = Vec::new();
    Vault::new(&store, &keys)
        .unlock_with_feeds(&state.profiles, &mut feeds, |name, address| {
            assert_eq!((name, address), ("Example", url));
        })
        .unwrap();
    assert_eq!(feeds.len(), 1);
    struct Panel;
    impl crate::network::Transport for Panel {
        fn get(
            &mut self,
            address: &url::Url,
            _: usize,
        ) -> Result<Vec<u8>, crate::network::RequestError> {
            assert_eq!(address.as_str(), "https://feed.example/private-token");
            Ok(b"socks://example.net:1080#Renewed".to_vec())
        }
    }
    let mut client = crate::network::Client::new(Panel);
    let list = crate::profiles::Profiles::load_with(&store, &keys).unwrap();
    let (renewed, _) = list
        .change_with(
            &store,
            &keys,
            Some(&mut client),
            crate::profiles::subscriptions::Change::Refresh(0),
        )
        .unwrap();
    assert!(renewed.labels().any(|(name, _)| name == "Renewed"));
    assert_eq!(renewed.subscription_names().next(), Some("Example"));
    assert!(
        !fs::read_to_string(data.path().join("state.json"))
            .unwrap()
            .contains("private-token")
    );
}

#[test]
fn old_marker_never_reimports_deleted_ordinary_profiles() {
    let legacy = legacy_dir();
    let data = tempfile::tempdir().unwrap();
    let store = Store::at(data.path().into());
    fs::write(data.path().join(MARKER), b"1\n").unwrap();
    assert!(pending(&store, legacy.path()));
    let report = migrate(&store, &Keys::default(), legacy.path(), &secrets(false)).unwrap();
    assert_eq!(report.migrated, 0);
    assert_eq!(report.skipped.len(), 1);
    assert!(!pending(&store, legacy.path()));
}

#[test]
fn legacy_tunnels_can_be_recovered_after_rc1() {
    let legacy = legacy_dir();
    let data = tempfile::tempdir().unwrap();
    let store = Store::at(data.path().into());
    let keys = Keys::default();
    let path = legacy.path().join("profiles.json");
    let input = serde_json::json!({"Version":1,"Profiles":[
        {"Id":WG,"Name":"Office","Protocol":"WireGuard"},
        {"Id":VLESS,"Name":"Home","Protocol":"AmneziaWG"},
        {"Id":LOCKED,"Name":"Away","Protocol":"OpenVpn"},
        {"Id":TROJAN,"Name":"Deleted","Protocol":"Trojan"}
    ]});
    fs::write(&path, input.to_string()).unwrap();
    fs::write(data.path().join(MARKER), b"1\n").unwrap();
    let mut creds = secrets(false);
    let conf = "[Interface]\nAddress = 10.1.0.2/32\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n";
    for id in [WG, VLESS] {
        creds.0.insert(id.into(), values(&[("config", conf)]));
    }
    let ovpn = "client\ndev tun\nremote vpn.example.org 1194\nremote-cert-tls server\nauth-user-pass\n<ca>\n-----BEGIN CERTIFICATE-----\nTUlJQ2Zha2VjYQ==\n-----END CERTIFICATE-----\n</ca>\n";
    creds.0.insert(
        LOCKED.into(),
        values(&[
            ("config", ovpn),
            ("username", "test"),
            ("password", "dummy"),
        ]),
    );
    let report = migrate(&store, &keys, legacy.path(), &creds).unwrap();
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    assert_eq!(report.migrated, 3);
    let list = crate::profiles::Profiles::load_with(&store, &keys).unwrap();
    assert_eq!(
        list.labels().map(|(name, _)| name).collect::<Vec<_>>(),
        ["Office", "Home", "Away"]
    );
}
