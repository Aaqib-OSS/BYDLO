use super::{Desktop, Notice, Phase, generated::ProfileRow, vpn::Vpn};
use bydlo_runtime::{
    IMPORT_BYTES,
    desktop::{self, ProfileError, Profiles, openvpn},
    storage::Store,
};
use slint::ComponentHandle;
use std::{cell::RefCell, io::Read, rc::Rc, sync::Arc, time::Duration};

pub(super) fn bind(
    ui: &Desktop,
    state: Rc<RefCell<Vpn>>,
    store: Arc<Store>,
) -> Result<(), Box<dyn std::error::Error>> {
    if ui.get_mock() {
        let mut state = state.borrow_mut();
        state.profiles.append(desktop::parse_subscription(
            "socks://example.org:1080#Helsinki\nsocks://example.net:1080#Tokyo",
        )?)?;
        ui.show_profiles(&state.profiles, 0);
    }
    if !ui.get_mock() && !ui.get_safe() {
        update_profiles(ui, state.clone(), store.clone(), None);
    }

    let weak = ui.as_weak();
    ui.on_import_source(move |source| {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_loading() {
            return;
        }
        ui.set_loading(true);
        let weak = ui.as_weak();
        let state = state.clone();
        let store = store.clone();
        // Let Slint close the popup before opening a native modal dialog.
        slint::Timer::single_shot(Duration::ZERO, move || {
            let Some(ui) = weak.upgrade() else { return };
            let selection = Import::select(source);
            ui.set_loading(false);
            match selection {
                Ok(Some(input)) => {
                    if !matches!(
                        ui.get_notice(),
                        Notice::PreferencesSaveFailed | Notice::ProxyRecoveryRequired
                    ) {
                        ui.set_notice(Notice::None);
                    }
                    update_profiles(&ui, state, store, Some(input))
                }
                Ok(None) => (),
                Err(notice) => ui.set_notice(notice),
            }
        });
    });
    Ok(())
}

impl Desktop {
    pub(super) fn apply_profiles(&self, vpn: &mut Vpn, result: Result<ProfileUpdate, Notice>) {
        self.set_loading(false);
        let notice = match result {
            Ok(update) => {
                self.show_profiles(&update.profiles, update.index);
                vpn.profiles = update.profiles;
                update.notice
            }
            Err(notice) => notice,
        };
        // A session may have failed while the worker was reading the vault.
        if !self.get_connection_error() && self.get_notice() != Notice::PreferencesSaveFailed {
            self.set_notice(notice);
        }
    }

    pub(super) fn show_profiles(&self, profiles: &Profiles, index: usize) {
        let rows = profiles
            .labels()
            .map(|(name, protocol)| ProfileRow {
                name: name.into(),
                protocol: protocol.into(),
            })
            .collect::<Vec<_>>();
        self.set_profiles(Rc::new(slint::VecModel::from(rows)).into());
        self.set_selected(index as i32);
    }
}

pub(super) enum Import {
    Clipboard(String),
    File(std::path::PathBuf, bool),
    /// Already parsed, for example an OpenVPN file after the login was entered.
    Ready(desktop::Subscription),
}

/// An OpenVPN file waiting for its login, with the file name as profile name.
pub(super) type PendingLogin = (Box<openvpn::Config>, Option<String>);

enum Step {
    Import(Import),
    Login(PendingLogin),
}

impl Import {
    fn select(source: i32) -> Result<Option<Self>, Notice> {
        if source == 0 {
            let text = arboard::Clipboard::new()
                .and_then(|mut c| c.get_text())
                .map_err(|_| Notice::ReadFailed)?;
            if text.len() > IMPORT_BYTES {
                return Err(Notice::InvalidSubscription);
            }
            return Ok(Some(Self::Clipboard(text)));
        }
        let picker = rfd::FileDialog::new();
        let picker = if source == 2 {
            picker.add_filter("QR", &["png", "jpg", "jpeg"])
        } else {
            picker
        };
        Ok(picker.pick_file().map(|path| Self::File(path, source == 2)))
    }

    /// Read text sources once and recognize tunnel files before link parsing.
    fn resolve(self) -> Result<Step, Notice> {
        let (text, name) = match self {
            Self::Clipboard(text) => (text, None),
            Self::File(path, false) => {
                let mut bytes = Vec::new();
                std::fs::File::open(&path)
                    .and_then(|f| f.take(IMPORT_BYTES as u64 + 1).read_to_end(&mut bytes))
                    .map_err(|_| Notice::ReadFailed)?;
                if bytes.len() > IMPORT_BYTES {
                    return Err(Notice::ReadFailed);
                }
                let text = String::from_utf8(bytes).map_err(|_| Notice::InvalidSubscription)?;
                let name = path
                    .file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned());
                (text, name)
            }
            other => return Ok(Step::Import(other)),
        };
        let config = text.trim_start_matches('\u{feff}');
        if config.lines().any(|line| {
            line.split('#')
                .next()
                .is_some_and(|s| s.trim() == "[Interface]")
        }) {
            return desktop::amneziawg_import(config, name)
                .map(|data| Step::Import(Self::Ready(data)))
                .map_err(|_| Notice::AwgRejected);
        }
        if !desktop::is_openvpn(config) {
            return Ok(Step::Import(Self::Clipboard(text)));
        }
        let config = openvpn::parse(config).map_err(|_| Notice::OpenvpnRejected)?;
        if config.needs_credentials() {
            return Ok(Step::Login((Box::new(config), name)));
        }
        desktop::openvpn_import(config, name)
            .map(|data| Step::Import(Self::Ready(data)))
            .map_err(|_| Notice::OpenvpnRejected)
    }

    fn parse(self) -> Result<desktop::Subscription, Notice> {
        match self.resolve()? {
            Step::Login(_) => Err(Notice::InvalidLogin),
            Step::Import(Self::Ready(data)) => Ok(data),
            Step::Import(Self::Clipboard(text)) => {
                desktop::parse_subscription(&text).map_err(|_| Notice::InvalidSubscription)
            }
            Step::Import(Self::File(path, qr)) => {
                let mut bytes = Vec::new();
                std::fs::File::open(path)
                    .and_then(|f| f.take(IMPORT_BYTES as u64 + 1).read_to_end(&mut bytes))
                    .map_err(|_| Notice::ReadFailed)?;
                if bytes.len() > IMPORT_BYTES {
                    return Err(Notice::ReadFailed);
                }
                if qr {
                    desktop::parse_qr_image(&bytes).map_err(|_| Notice::InvalidQr)
                } else {
                    desktop::parse_subscription(
                        std::str::from_utf8(&bytes).map_err(|_| Notice::InvalidSubscription)?,
                    )
                    .map_err(|_| Notice::InvalidSubscription)
                }
            }
        }
    }
}

pub(super) struct ProfileUpdate {
    profiles: Profiles,
    index: usize,
    notice: Notice,
}

impl ProfileUpdate {
    pub(super) fn prepare(
        mut profiles: Profiles,
        store: Option<&Store>,
        source: Import,
        active: Option<usize>,
    ) -> Result<Self, Notice> {
        let data = source.parse()?;
        let skipped = !data.skipped.is_empty();
        let count = data.profiles.len();
        let first = if let Some(store) = store {
            let (saved, index) = profiles
                .import(store, data, active)
                .map_err(profile_error)?;
            profiles = saved;
            index
        } else {
            profiles.append(data).map_err(profile_error)?
        };
        let notice = if skipped || profiles.labels().len() - first < count {
            Notice::EntriesSkipped
        } else if active.is_some() {
            Notice::ProfilesAdded
        } else {
            Notice::None
        };
        Ok(Self {
            profiles,
            index: active.unwrap_or(first),
            notice,
        })
    }
}

pub(super) fn profile_error(error: ProfileError) -> Notice {
    match error {
        ProfileError::Limit => Notice::ProfileLimit,
        ProfileError::Duplicate => Notice::DuplicateProfiles,
        ProfileError::Changed => Notice::ProfilesChanged,
        ProfileError::Vault(_) => Notice::VaultLocked,
        ProfileError::Recovery => Notice::ProfileRecoveryRequired,
        ProfileError::Store(_) => Notice::ProfileStorageFailed,
    }
}

pub(super) fn update_profiles(
    ui: &Desktop,
    state: Rc<RefCell<Vpn>>,
    store: Arc<Store>,
    import: Option<Import>,
) {
    if ui.get_loading() {
        return;
    }
    let temporary = ui.get_mock() || ui.get_safe();
    let active = (ui.get_phase() != Phase::Idle).then(|| ui.get_selected() as usize);
    let profiles = state.borrow().profiles.clone();
    ui.set_loading(true);
    let weak = ui.as_weak();
    let work = tokio::task::spawn_blocking(move || {
        if let Some(source) = import {
            let source = match source.resolve() {
                Ok(Step::Import(source)) => source,
                Ok(Step::Login(pending)) => return Ok(Err(pending)),
                Err(notice) => return Err(notice),
            };
            ProfileUpdate::prepare(
                profiles,
                (!temporary).then_some(store.as_ref()),
                source,
                active,
            )
            .map(Ok)
        } else {
            Profiles::load(&store)
                .map(|profiles| {
                    Ok(ProfileUpdate {
                        profiles,
                        index: 0,
                        notice: Notice::None,
                    })
                })
                .map_err(profile_error)
        }
    });
    if slint::spawn_local(async move {
        let result = work.await.unwrap_or(Err(Notice::ProfileStorageFailed));
        if let Some(ui) = weak.upgrade() {
            match result {
                Ok(Err(pending)) => {
                    ui.set_loading(false);
                    state.borrow_mut().login = Some(pending);
                    ui.set_login_open(true);
                }
                Ok(Ok(update)) => ui.apply_profiles(&mut state.borrow_mut(), Ok(update)),
                Err(notice) => ui.apply_profiles(&mut state.borrow_mut(), Err(notice)),
            }
        }
    })
    .is_err()
    {
        ui.set_loading(false);
        ui.set_notice(Notice::ProfileStorageFailed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn import_errors_do_not_require_native_dialogs() {
        assert!(matches!(
            Import::Clipboard("bad".into()).parse(),
            Err(Notice::InvalidSubscription)
        ));
        assert!(matches!(
            Import::File("".into(), false).parse(),
            Err(Notice::ReadFailed)
        ));
        assert!(matches!(
            Import::File(
                std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
                true
            )
            .parse(),
            Err(Notice::InvalidQr)
        ));
    }

    #[test]
    fn amneziawg_from_file_or_clipboard_rejects_hooks() {
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let text = format!(
            "[Interface]\nPrivateKey={key}\nAddress=10.8.0.2/32\nJc=3\n[Peer]\nPublicKey={key}\nEndpoint=203.0.113.7:51820\nAllowedIPs=0.0.0.0/0\n"
        );
        let dir = std::env::temp_dir().join(format!("bydlo-awg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("Office.conf");
        std::fs::write(&file, format!("\u{feff}# comment\n{text}")).unwrap();
        let mut profiles = Profiles::default();
        profiles
            .append(Import::File(file, false).parse().unwrap())
            .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            profiles.labels().next(),
            Some(("Office".into(), "AmneziaWG"))
        );
        assert!(Import::Clipboard(text.clone()).parse().is_ok());
        assert!(matches!(
            Import::Clipboard(format!("{text}PostUp=x\n")).parse(),
            Err(Notice::AwgRejected)
        ));
    }

    #[test]
    fn openvpn_files_need_a_safe_config_and_ask_for_a_missing_login() {
        let base = "client\ndev tun\nremote vpn.example.org 1194\nauth-user-pass\n<ca>\n\
                    -----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n</ca>\n";
        let dir = std::env::temp_dir().join(format!("bydlo-ovpn-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("Office VPN.ovpn");
        std::fs::write(&file, base).unwrap();
        let step = Import::File(file, false).resolve();
        std::fs::remove_dir_all(&dir).unwrap();
        let Ok(Step::Login((mut config, name))) = step else {
            panic!("login expected");
        };
        assert_eq!(name.as_deref(), Some("Office VPN"));
        assert!(matches!(
            Import::Clipboard(base.into()).parse(),
            Err(Notice::InvalidLogin)
        ));
        assert!(config.set_credentials("alice", "line\nbreak").is_err());
        config.set_credentials("alice", "fake-secret").unwrap();
        let data = desktop::openvpn_import(*config, name).unwrap();
        let mut profiles = Profiles::default();
        profiles.append(data).unwrap();
        assert_eq!(
            profiles.labels().next(),
            Some(("Office VPN".to_owned(), "OpenVPN"))
        );
        for bad in ["script-security 2\nup x\n", "ca ca.crt\n", "plugin x\n"] {
            assert!(matches!(
                Import::Clipboard(format!("{base}{bad}")).parse(),
                Err(Notice::OpenvpnRejected)
            ));
        }
    }
}
