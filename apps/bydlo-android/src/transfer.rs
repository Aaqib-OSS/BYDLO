//! Settings → Transfer on Android (ADR-0014): the shared sheet of `desktop.slint`, the system
//! file picker, save dialog and share sheet, and `.bydlo` files opened from other apps.
//! Key derivation runs on a worker thread; results return through the Slint event loop.
use super::generated::{Desktop, Notice, ProfileRow};
use bydlo_runtime::{
    IMPORT_BYTES,
    profiles::{ProfileError, Profiles},
    storage::Store,
    transfer::{self, Contents, Error, FormatError, Secret},
};
use slint::{ComponentHandle, ModelRc, VecModel};
use std::{cell::RefCell, rc::Rc, sync::Arc, time::Duration};
use zeroize::Zeroizing;

/// Events of the document provider (see `bydlo_platform::android::documents`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Event {
    Opened(Vec<u8>),
    ReadFailed,
    Saved,
    SaveFailed,
    Cancelled,
}

/// The document provider. Android uses the activity; tests use a fake.
pub(crate) trait Documents: 'static {
    fn open(&self) -> bool;
    fn save(&self, bytes: &[u8]) -> bool;
    fn share(&self, bytes: &[u8]) -> bool;
    fn take(&self) -> Option<Event>;
}

#[cfg(target_os = "android")]
pub(crate) struct Activity;

#[cfg(target_os = "android")]
impl Documents for Activity {
    fn open(&self) -> bool {
        transfer::documents::open().is_ok()
    }
    fn save(&self, bytes: &[u8]) -> bool {
        transfer::documents::save(bytes).is_ok()
    }
    fn share(&self, bytes: &[u8]) -> bool {
        transfer::documents::share(bytes).is_ok()
    }
    fn take(&self) -> Option<Event> {
        use transfer::documents::Event as E;
        Some(match transfer::documents::take()? {
            E::Opened(bytes) => Event::Opened(bytes),
            E::ReadFailed => Event::ReadFailed,
            E::Saved => Event::Saved,
            E::SaveFailed => Event::SaveFailed,
            E::Cancelled => Event::Cancelled,
        })
    }
}

#[derive(Default)]
struct Pending {
    /// Bytes of the file being imported; encrypted, but cleared anyway.
    file: Option<Zeroizing<Vec<u8>>>,
    contents: Option<Contents>,
    /// An export waits for the save dialog; the share sheet needs no answer.
    exporting: bool,
}

fn profile_notice(error: ProfileError) -> Notice {
    match error {
        ProfileError::Limit => Notice::ProfileLimit,
        ProfileError::Duplicate => Notice::DuplicateProfiles,
        ProfileError::Changed => Notice::ProfilesChanged,
        ProfileError::Vault(_) => Notice::VaultLocked,
        ProfileError::Recovery => Notice::ProfileRecoveryRequired,
        ProfileError::Store(_) => Notice::ProfileStorageFailed,
    }
}

pub(crate) fn show_profiles(ui: &Desktop, profiles: &Profiles) {
    let rows = profiles
        .labels()
        .map(|(name, protocol)| ProfileRow {
            name: name.into(),
            protocol: protocol.into(),
        })
        .collect::<Vec<_>>();
    ui.set_profiles(ModelRc::new(VecModel::from(rows)));
    ui.set_selected(0);
}

/// Run `work` on a worker thread and hand its result to `done` on the UI thread.
fn background<T: Send + 'static>(
    ui: &Desktop,
    work: impl FnOnce() -> T + Send + 'static,
    done: impl FnOnce(&Desktop, T) + 'static,
) {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let spawned = std::thread::Builder::new()
        .name("bydlo-transfer".into())
        .spawn(move || {
            let _ = sender.send(work());
        });
    let weak = ui.as_weak();
    let waiting = spawned.is_ok()
        && slint::spawn_local(async move {
            let result = receiver.await;
            let Some(ui) = weak.upgrade() else { return };
            match result {
                Ok(result) => done(&ui, result),
                Err(_) => failed(&ui),
            }
        })
        .is_ok();
    if !waiting {
        failed(ui);
    }
}

fn failed(ui: &Desktop) {
    ui.set_transfer_busy(false);
    ui.set_transfer_step(0);
    ui.set_notice(Notice::ProfileStorageFailed);
}

fn export_notice(error: Error) -> Notice {
    match error {
        Error::Profiles(e) => profile_notice(e),
        Error::File => Notice::TransferWriteFailed,
        Error::Format(_) | Error::Random => Notice::ProfileStorageFailed,
    }
}

/// Wire the transfer sheet to `store`. Returns the timer that polls the document provider;
/// keep it alive as long as the window.
pub(crate) fn bind(
    ui: &Desktop,
    store: Arc<Store>,
    profiles: Rc<RefCell<Profiles>>,
    documents: Rc<dyn Documents>,
) -> slint::Timer {
    ui.set_transfer_available(true);
    ui.set_share_available(true);
    let pending = Rc::new(RefCell::new(Pending::default()));

    for share in [false, true] {
        let data = store.clone();
        let docs = documents.clone();
        let state = pending.clone();
        let handler = move |ui: &Desktop, password: slint::SharedString, appearance: bool| {
            let password = Secret::new(password.to_string());
            let store = data.clone();
            let docs = docs.clone();
            let state = state.clone();
            ui.set_transfer_busy(true);
            background(
                ui,
                move || transfer::seal(&store, &password, appearance),
                move |ui, result| match result {
                    Ok((bytes, _)) => {
                        let bytes = Zeroizing::new(bytes);
                        if share {
                            ui.set_transfer_busy(false);
                            ui.set_transfer_step(0);
                            if !docs.share(&bytes) {
                                ui.set_notice(Notice::TransferWriteFailed);
                            }
                        } else if docs.save(&bytes) {
                            // Busy until the save dialog reports back through `take`.
                            state.borrow_mut().exporting = true;
                        } else {
                            ui.set_transfer_busy(false);
                            ui.set_transfer_step(0);
                            ui.set_notice(Notice::TransferWriteFailed);
                        }
                    }
                    Err(error) => {
                        ui.set_transfer_busy(false);
                        ui.set_transfer_step(0);
                        ui.set_notice(export_notice(error));
                    }
                },
            );
        };
        let weak = ui.as_weak();
        let handler = move |password, appearance| {
            if let Some(ui) = weak.upgrade() {
                handler(&ui, password, appearance);
            }
        };
        if share {
            ui.on_share_transfer(handler);
        } else {
            ui.on_export_transfer(handler);
        }
    }

    let weak = ui.as_weak();
    let docs = documents.clone();
    ui.on_import_transfer(move || {
        if let Some(ui) = weak.upgrade()
            && !docs.open()
        {
            ui.set_notice(Notice::ReadFailed);
        }
    });

    let weak = ui.as_weak();
    let state = pending.clone();
    ui.on_open_transfer(move |password| {
        let Some(ui) = weak.upgrade() else { return };
        let Some(file) = state.borrow_mut().file.take() else {
            ui.set_transfer_step(0);
            return;
        };
        let password = Secret::new(password.to_string());
        ui.set_transfer_busy(true);
        ui.set_transfer_wrong(false);
        let state = state.clone();
        background(
            &ui,
            move || {
                let result = transfer::open_bytes(&file, &password);
                (file, result)
            },
            move |ui, (file, result)| {
                ui.set_transfer_busy(false);
                match result {
                    Ok(contents) => {
                        let preview = contents.preview();
                        let rows = preview
                            .profiles
                            .into_iter()
                            .map(|(name, protocol)| format!("{name} · {protocol}").into())
                            .collect::<Vec<slint::SharedString>>();
                        ui.set_transfer_preview(ModelRc::new(VecModel::from(rows)));
                        // The preview keeps no appearance settings yet.
                        ui.set_transfer_has_appearance(false);
                        state.borrow_mut().contents = Some(contents);
                        ui.set_transfer_step(3);
                    }
                    Err(Error::Format(FormatError::Password)) => {
                        // Keep the file for another attempt.
                        state.borrow_mut().file = Some(file);
                        ui.set_transfer_wrong(true);
                    }
                    Err(error) => {
                        ui.set_transfer_step(0);
                        ui.set_notice(match error {
                            Error::Format(FormatError::Future) => Notice::TransferNewer,
                            _ => Notice::TransferInvalid,
                        });
                    }
                }
            },
        );
    });

    let weak = ui.as_weak();
    let state = pending.clone();
    let data = store.clone();
    let saved = profiles.clone();
    ui.on_apply_transfer(move |_appearance| {
        let Some(ui) = weak.upgrade() else { return };
        let Some(contents) = state.borrow_mut().contents.take() else {
            ui.set_transfer_step(0);
            return;
        };
        ui.set_transfer_preview(ModelRc::default());
        let count = contents.profiles.len();
        let current = saved.borrow().clone();
        let store = data.clone();
        let saved = saved.clone();
        ui.set_transfer_busy(true);
        background(
            &ui,
            move || transfer::apply(&store, &current, contents, None),
            move |ui, result| {
                ui.set_transfer_busy(false);
                ui.set_transfer_step(0);
                match result {
                    Ok(applied) => {
                        show_profiles(ui, &applied.profiles);
                        if applied.added > 0 {
                            ui.set_selected(applied.first as i32);
                        }
                        *saved.borrow_mut() = applied.profiles;
                        if applied.added == 0 && count > 0 {
                            ui.set_notice(Notice::DuplicateProfiles);
                        } else if applied.added < count {
                            ui.set_notice(Notice::EntriesSkipped);
                        }
                    }
                    Err(Error::Profiles(e)) => ui.set_notice(profile_notice(e)),
                    Err(_) => ui.set_notice(Notice::ProfileStorageFailed),
                }
            },
        );
    });

    let weak = ui.as_weak();
    let state = pending.clone();
    ui.on_cancel_transfer(move || {
        *state.borrow_mut() = Pending::default();
        if let Some(ui) = weak.upgrade() {
            ui.set_transfer_wrong(false);
            ui.set_transfer_preview(ModelRc::default());
        }
    });

    let weak = ui.as_weak();
    let timer = slint::Timer::default();
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(250),
        move || {
            let Some(ui) = weak.upgrade() else { return };
            while let Some(event) = documents.take() {
                handle(&ui, &pending, event);
            }
        },
    );
    timer
}

fn handle(ui: &Desktop, pending: &RefCell<Pending>, event: Event) {
    let exporting = std::mem::take(&mut pending.borrow_mut().exporting);
    match event {
        Event::Opened(bytes) => {
            pending.borrow_mut().exporting = exporting;
            if exporting || ui.get_transfer_busy() {
                return;
            }
            if bytes.len() > IMPORT_BYTES {
                ui.set_notice(Notice::TransferInvalid);
                return;
            }
            *pending.borrow_mut() = Pending {
                file: Some(Zeroizing::new(bytes)),
                ..Pending::default()
            };
            ui.set_transfer_wrong(false);
            ui.set_transfer_preview(ModelRc::default());
            ui.set_transfer_step(2);
        }
        Event::ReadFailed => {
            pending.borrow_mut().exporting = exporting;
            ui.set_notice(Notice::ReadFailed);
        }
        Event::Saved | Event::SaveFailed | Event::Cancelled if exporting => {
            ui.set_transfer_busy(false);
            ui.set_transfer_step(0);
            match event {
                Event::Saved => ui.set_notice(Notice::TransferExported),
                Event::SaveFailed => ui.set_notice(Notice::TransferWriteFailed),
                _ => {}
            }
        }
        Event::Saved | Event::SaveFailed | Event::Cancelled => {}
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests {
    use super::*;

    #[derive(Default)]
    pub(crate) struct Fake {
        pub(crate) events: RefCell<Vec<Event>>,
        pub(crate) saved: RefCell<Vec<Vec<u8>>>,
        pub(crate) opened: RefCell<usize>,
    }

    impl Documents for Rc<Fake> {
        fn open(&self) -> bool {
            *self.opened.borrow_mut() += 1;
            true
        }
        fn save(&self, bytes: &[u8]) -> bool {
            self.saved.borrow_mut().push(bytes.to_vec());
            true
        }
        fn share(&self, bytes: &[u8]) -> bool {
            self.save(bytes)
        }
        fn take(&self) -> Option<Event> {
            let mut events = self.events.borrow_mut();
            (!events.is_empty()).then(|| events.remove(0))
        }
    }

    // Slint allows one UI thread per process: the crate's only Slint test calls these.
    pub(crate) fn opened_files_start_the_password_step_and_save_results_end_the_export() {
        let ui = Desktop::new().unwrap();
        let pending = RefCell::new(Pending::default());
        handle(&ui, &pending, Event::Opened(vec![0; IMPORT_BYTES + 1]));
        assert_eq!(ui.get_notice(), Notice::TransferInvalid);
        assert_eq!(ui.get_transfer_step(), 0);
        handle(&ui, &pending, Event::Opened(b"BYDLO-transfer".to_vec()));
        assert_eq!(ui.get_transfer_step(), 2);
        assert!(pending.borrow().file.is_some());
        handle(&ui, &pending, Event::ReadFailed);
        assert_eq!(ui.get_notice(), Notice::ReadFailed);
        // A save result without a pending export changes nothing.
        ui.set_notice(Notice::None);
        handle(&ui, &pending, Event::Saved);
        assert_eq!(ui.get_notice(), Notice::None);
        ui.set_transfer_step(1);
        ui.set_transfer_busy(true);
        pending.borrow_mut().exporting = true;
        handle(&ui, &pending, Event::Saved);
        assert_eq!(ui.get_notice(), Notice::TransferExported);
        assert!(!ui.get_transfer_busy());
        assert_eq!(ui.get_transfer_step(), 0);
        pending.borrow_mut().exporting = true;
        ui.set_transfer_busy(true);
        handle(&ui, &pending, Event::Cancelled);
        assert!(!ui.get_transfer_busy());
        pending.borrow_mut().exporting = true;
        ui.set_transfer_busy(true);
        handle(&ui, &pending, Event::SaveFailed);
        assert!(!ui.get_transfer_busy());
        assert_eq!(ui.get_notice(), Notice::TransferWriteFailed);
    }

    pub(crate) fn bound_sheet_opens_the_picker_and_polls_events() {
        let ui = Desktop::new().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::at(dir.path().to_owned()));
        let fake = Rc::new(Fake::default());
        let _timer = bind(
            &ui,
            store,
            Rc::new(RefCell::new(Profiles::default())),
            Rc::new(fake.clone()),
        );
        assert!(ui.get_transfer_available() && ui.get_share_available());
        ui.invoke_import_transfer();
        assert_eq!(*fake.opened.borrow(), 1);
        fake.events
            .borrow_mut()
            .push(Event::Opened(b"BYDLO-transfer".to_vec()));
        i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(300));
        slint::platform::update_timers_and_animations();
        assert_eq!(ui.get_transfer_step(), 2);
        ui.invoke_cancel_transfer();
        ui.set_transfer_step(0);
    }
}
