#![cfg(windows)]

//! Opt-in checks against the current Windows session. Never print system values.
use bydlo_platform::{autostart, autostart::Autostart, data_directory, user_proxy};

#[test]
#[ignore = "reads the current Windows session"]
fn local_data_path() {
    let path = data_directory().expect("data directory unavailable");
    if let Some(dir) = std::env::var_os("BYDLO_DATA_DIR").filter(|s| !s.is_empty()) {
        assert!(path == std::path::Path::new(&dir));
    } else {
        let base = directories::BaseDirs::new().expect("LocalAppData unavailable");
        assert!(path == base.data_local_dir().join("BYDLO/BYDLO/data"));
    }
}

#[test]
#[ignore = "reads the current Windows session"]
fn credential_manager_missing_entry() {
    // Use a separate target, never the application's vault.
    let account = format!("probe-{}", std::process::id());
    let entry = keyring::Entry::new("org.bydlo.desktop.test", &account).unwrap();
    assert!(matches!(entry.get_secret(), Err(keyring::Error::NoEntry)));
}

#[test]
#[ignore = "reads the current Windows session"]
fn current_user_run_key() {
    autostart::current_user().unwrap().is_enabled().unwrap();
}

#[test]
#[ignore = "reads the current Windows session"]
fn lan_proxy_snapshot() {
    let (flags, server) = user_proxy::read().unwrap();
    user_proxy::validate(flags, &server).unwrap();
}
