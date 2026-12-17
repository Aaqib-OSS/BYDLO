use super::{Desktop, Network, Notice, Phase};
use bydlo_runtime::{
    components::{Component, Engine, Id, Package},
    storage::Store,
};
use slint::ComponentHandle;

pub(super) fn details(id: Id) -> slint::SharedString {
    let Ok(package) = Package::current(id) else {
        return Default::default();
    };
    format!(
        "{} · {:.1} MiB · {}\n{}",
        package.version(),
        package.size() as f64 / 1_048_576.0,
        package.license(),
        // A built component has no published URL; it ships only inside the release archive.
        if package.is_built() {
            package.filename()
        } else {
            package.url()
        }
    )
    .into()
}

pub(super) fn bind(ui: &Desktop, store: &Store, client: Option<Network>) {
    let data = store.directory().to_owned();
    for kind in [Engine::SingBox, Engine::Xray] {
        let installed = Component::current(kind)
            .and_then(|c| c.package().resolve(&data, None))
            .is_ok();
        if kind == Engine::Xray {
            ui.set_installed_xr(installed);
        } else {
            ui.set_installed_sb(installed);
        }
    }
    let weak = ui.as_weak();
    ui.on_download(move |xray| {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_downloading() || ui.get_phase() != Phase::Idle || ui.get_safe() || ui.get_mock() {
            return;
        }
        ui.set_downloading(true);
        ui.set_notice(Notice::None);
        let data = data.clone();
        let weak = weak.clone();
        let client = client.clone();
        tokio::task::spawn_blocking(move || {
            let kind = if xray { Engine::Xray } else { Engine::SingBox };
            let ok = client.is_some_and(|client| {
                let Ok(mut client) = client.lock() else {
                    return false;
                };
                Component::current(kind).is_ok_and(|component| {
                    component
                        .download(&data, &mut client, &Default::default())
                        .is_ok()
                })
            });
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_downloading(false);
                if !ok {
                    ui.set_notice(Notice::DownloadFailed);
                } else if xray {
                    ui.set_installed_xr(true);
                } else {
                    ui.set_installed_sb(true);
                }
            });
        });
    });
}
