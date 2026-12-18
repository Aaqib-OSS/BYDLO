//! Settings → Transfer: `.bydlo` export and import (ADR-0014). The sheet in `desktop.slint`
//! collects the password; this module opens the native file dialogs and runs the slow
//! key derivation off the UI thread.
use super::{Desktop, Notice, Phase, import::profile_error, vpn::Vpn};
use bydlo_runtime::{
    storage::Store,
    transfer::{self, Contents, Error, FormatError, Secret},
};
use slint::ComponentHandle;
use std::{cell::RefCell, path::PathBuf, rc::Rc, sync::Arc, time::Duration};

#[derive(Default)]
struct Pending {
    path: Option<PathBuf>,
    contents: Option<Contents>,
}

pub(super) fn bind(ui: &Desktop, state: Rc<RefCell<Vpn>>, store: Arc<Store>) {
    let pending = Rc::new(RefCell::new(Pending::default()));

    let weak = ui.as_weak();
    let data = store.clone();
    ui.on_export_transfer(move |password, appearance| {
        let password = Secret::new(password.to_string());
        let weak = weak.clone();
        let store = data.clone();
        // Let Slint repaint before the native modal dialog opens.
        slint::Timer::single_shot(Duration::ZERO, move || {
            let Some(ui) = weak.upgrade() else { return };
            let Some(path) = rfd::FileDialog::new()
                .add_filter("BYDLO", &["bydlo"])
                .set_file_name("profiles.bydlo")
                .save_file()
            else {
                return;
            };
            ui.set_transfer_busy(true);
            let work = tokio::task::spawn_blocking(move || {
                transfer::export(&store, &path, &password, appearance)
            });
            let weak = ui.as_weak();
            spawn(&ui, async move {
                let result = work.await;
                let Some(ui) = weak.upgrade() else { return };
                ui.set_transfer_busy(false);
                ui.set_transfer_step(0);
                ui.set_notice(match result {
                    Ok(Ok(_)) => Notice::TransferExported,
                    Ok(Err(Error::File)) => Notice::TransferWriteFailed,
                    Ok(Err(Error::Profiles(e))) => profile_error(e),
                    Ok(Err(Error::Format(_) | Error::Random)) | Err(_) => {
                        Notice::ProfileStorageFailed
                    }
                });
            });
        });
    });

    let weak = ui.as_weak();
    let selected = pending.clone();
    ui.on_import_transfer(move || {
        let weak = weak.clone();
        let selected = selected.clone();
        slint::Timer::single_shot(Duration::ZERO, move || {
            let Some(ui) = weak.upgrade() else { return };
            let Some(path) = rfd::FileDialog::new()
                .add_filter("BYDLO", &["bydlo"])
                .pick_file()
            else {
                return;
            };
            *selected.borrow_mut() = Pending {
                path: Some(path),
                contents: None,
            };
            ui.set_transfer_wrong(false);
            ui.set_transfer_step(2);
        });
    });

    let weak = ui.as_weak();
    let opened = pending.clone();
    ui.on_open_transfer(move |password| {
        let Some(ui) = weak.upgrade() else { return };
        let Some(path) = opened.borrow().path.clone() else {
            ui.set_transfer_step(0);
            return;
        };
        let password = Secret::new(password.to_string());
        ui.set_transfer_busy(true);
        ui.set_transfer_wrong(false);
        let work = tokio::task::spawn_blocking(move || transfer::open(&path, &password));
        let weak = ui.as_weak();
        let opened = opened.clone();
        spawn(&ui, async move {
            let result = work.await;
            let Some(ui) = weak.upgrade() else { return };
            ui.set_transfer_busy(false);
            match result {
                Ok(Ok(contents)) => {
                    let preview = contents.preview();
                    let rows = preview
                        .profiles
                        .into_iter()
                        .map(|(name, protocol)| format!("{name} · {protocol}").into())
                        .collect::<Vec<slint::SharedString>>();
                    ui.set_transfer_preview(Rc::new(slint::VecModel::from(rows)).into());
                    ui.set_transfer_has_appearance(preview.appearance);
                    opened.borrow_mut().contents = Some(contents);
                    ui.set_transfer_step(3);
                }
                Ok(Err(Error::Format(FormatError::Password))) => ui.set_transfer_wrong(true),
                other => {
                    *opened.borrow_mut() = Pending::default();
                    ui.set_transfer_step(0);
                    ui.set_notice(match other {
                        Ok(Err(Error::File)) => Notice::ReadFailed,
                        Ok(Err(Error::Format(FormatError::Future))) => Notice::TransferNewer,
                        _ => Notice::TransferInvalid,
                    });
                }
            }
        });
    });

    let weak = ui.as_weak();
    let chosen = pending.clone();
    ui.on_apply_transfer(move |appearance| {
        let Some(ui) = weak.upgrade() else { return };
        let Some(contents) = std::mem::take(&mut *chosen.borrow_mut()).contents else {
            ui.set_transfer_step(0);
            return;
        };
        if appearance && let Some(look) = &contents.appearance {
            let mut prefs = ui.prefs();
            transfer::apply_appearance(&mut prefs, look);
            // The preference timer saves the new appearance.
            if ui.configure(&prefs).is_err() {
                ui.set_notice(Notice::LanguageSwitchFailed);
            }
        }
        ui.set_transfer_preview(Default::default());
        let count = contents.profiles.len();
        let active = (ui.get_phase() != Phase::Idle).then(|| ui.get_selected() as usize);
        let current = state.borrow().profiles.clone();
        let store = store.clone();
        ui.set_transfer_busy(true);
        ui.set_loading(true);
        let work = tokio::task::spawn_blocking(move || {
            transfer::apply(&store, &current, contents, active)
        });
        let weak = ui.as_weak();
        let state = state.clone();
        spawn(&ui, async move {
            let result = work.await;
            let Some(ui) = weak.upgrade() else { return };
            ui.set_transfer_busy(false);
            ui.set_loading(false);
            ui.set_transfer_step(0);
            match result {
                Ok(Ok(applied)) => {
                    ui.show_profiles(&applied.profiles, active.unwrap_or(applied.first));
                    state.borrow_mut().profiles = applied.profiles;
                    ui.set_notice(if applied.added == 0 && count > 0 {
                        Notice::DuplicateProfiles
                    } else if applied.added < count {
                        Notice::EntriesSkipped
                    } else if active.is_some() {
                        Notice::ProfilesAdded
                    } else {
                        Notice::None
                    });
                }
                Ok(Err(Error::Profiles(e))) => ui.set_notice(profile_error(e)),
                _ => ui.set_notice(Notice::ProfileStorageFailed),
            }
        });
    });

    let weak = ui.as_weak();
    ui.on_cancel_transfer(move || {
        *pending.borrow_mut() = Pending::default();
        if let Some(ui) = weak.upgrade() {
            ui.set_transfer_wrong(false);
            ui.set_transfer_preview(Default::default());
        }
    });
}

fn spawn(ui: &Desktop, work: impl std::future::Future<Output = ()> + 'static) {
    if slint::spawn_local(work).is_err() {
        ui.set_transfer_busy(false);
        ui.set_loading(false);
        ui.set_transfer_step(0);
        ui.set_notice(Notice::ProfileStorageFailed);
    }
}
