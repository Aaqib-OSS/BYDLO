//! Every button and switch does something in every state of the window (#1051).
use super::super::generated::{MigrationStep, StorageState, UpdateState};
use super::*;
use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementQuery};
use slint::platform::PointerEventButton;
use std::collections::BTreeSet;

type Calls = Rc<RefCell<Vec<String>>>;

struct State {
    name: &'static str,
    prepare: fn(&Desktop),
    /// Controls that may ignore a click here, with the reason next to them.
    silent: &'static [&'static str],
}

/// Records the calls of the interface instead of performing them. Returns the names.
macro_rules! record {
    ($ui:ident, $calls:ident, $($on:ident($($arg:ident),*) $(= $answer:expr)?;)*) => {{
        $(
            let log = $calls.clone();
            $ui.$on(move |$($arg),*| {
                let arguments: Vec<String> = vec![$(format!("{:?}", $arg)),*];
                log.borrow_mut().push(format!("{} {arguments:?}", stringify!($on)));
                $($answer)?
            });
        )*
        [$(stringify!($on)),*]
    }};
}

fn settle() {
    for _ in 0..2 {
        slint::platform::update_timers_and_animations();
        i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(400));
    }
    slint::platform::update_timers_and_animations();
}

fn text_model(items: &[&str]) -> slint::ModelRc<slint::SharedString> {
    let items: Vec<_> = items.iter().copied().map(Into::into).collect();
    Rc::new(slint::VecModel::from(items)).into()
}

fn fill(ui: &Desktop, label: &str, text: &str) {
    ElementHandle::find_by_accessible_label(ui, label)
        .find(|e| e.accessible_value().is_some())
        .unwrap_or_else(|| panic!("no field “{label}”"))
        .set_accessible_value(text);
    settle();
}

fn go(ui: &Desktop, page: i32, buttons: &[&str]) {
    ui.set_page(page);
    settle();
    for button in buttons {
        press(ui, button);
        settle();
    }
}

/// A window with everything available, as on a computer with the helper and saved profiles.
fn window(state: &State) -> (Desktop, Calls, Vec<&'static str>) {
    let ui = Desktop::new().unwrap();
    ui.configure(&Settings {
        language: Some(AppLanguage::En),
        ..Settings::default()
    })
    .unwrap();
    let calls = Calls::default();
    let names = record!(ui, calls,
        on_pick_accent(hex, live) = true;
        on_save_network();
        on_choose_engine(engine);
        on_setup_helper(install);
        on_vpn_settings();
        on_edit_profile(index, name, delete);
        on_profile_selected(index);
        on_share_link(index, picture);
        on_check_latency();
        on_set_login(on);
        on_preview_report();
        on_copy_report();
        on_check_updates();
        on_open_release();
        on_migrate_profiles();
        on_share_transfer(password, appearance);
        on_theme_file(export);
        on_export_transfer(password, appearance);
        on_import_transfer();
        on_open_transfer(password);
        on_apply_transfer(appearance);
        on_cancel_transfer();
        on_toggle();
        on_enable_key_file();
        on_restore_state();
        on_restore_network();
        on_archive_journal();
        on_login_submit(user, password) = true;
        on_login_cancel();
        on_install_driver();
        on_telegram();
        on_save_telegram(form);
        on_telegram_key();
        on_zapret();
        on_copy_link();
        on_open_telegram();
        on_import_source(source);
        on_subscription(index, remove, name, url);
        on_quit();
    );
    ui.set_windows(true);
    ui.set_openvpn_version("1.0".into());
    ui.set_transfer_available(true);
    ui.set_migration_pending(true);
    ui.set_device_mode_available(true);
    ui.set_system_proxy_available(true);
    ui.set_autostart_available(true);
    ui.set_has_tray(true);
    ui.set_latency_available(true);
    ui.set_zap_supported(true);
    ui.set_zap_strategies(text_model(&["general", "alt"]));
    ui.set_subscription_names(text_model(&["Home"]));
    ui.set_subscription_sizes(Rc::new(slint::VecModel::from(vec![2])).into());
    let rows = [
        ("Helsinki", "VLESS"),
        ("Tokyo", "SOCKS"),
        ("Mine", "sing-box JSON"),
    ];
    let rows: Vec<_> = rows
        .map(|(name, protocol)| ProfileRow {
            name: name.into(),
            protocol: protocol.into(),
        })
        .into();
    ui.set_profiles(Rc::new(slint::VecModel::from(rows)).into());
    ui.set_selected(0);
    // Queries skip what a page would have to scroll to.
    ui.window().set_size(slint::LogicalSize::new(820., 4000.));
    ui.show().unwrap();
    settle();
    (state.prepare)(&ui);
    settle();
    calls.borrow_mut().clear();
    (ui, calls, names.to_vec())
}

fn is_control(element: &ElementHandle) -> bool {
    matches!(
        element.accessible_role(),
        Some(AccessibleRole::Button | AccessibleRole::Switch | AccessibleRole::RadioButton)
    ) && element.accessible_label().is_some_and(|l| !l.is_empty())
        && element.size().width > 0.
        && element.size().height > 0.
        // A disabled control is drawn pale.
        && element.computed_opacity() > 0.9
}

/// The controls that a person can reach: an open dialog or menu covers the page.
fn controls(ui: &Desktop) -> Vec<ElementHandle> {
    const MENU: [&str; 4] = ["Clipboard", "File", "QR image", "Subscription by URL"];
    let dialog = ElementQuery::from_root(ui)
        .match_inherits("Modal")
        .find_first()
        .is_some();
    let found = if dialog {
        ElementQuery::from_root(ui)
            .match_inherits("Modal")
            .match_descendants()
            .match_predicate(is_control)
            .find_all()
    } else {
        ElementQuery::from_root(ui)
            .match_predicate(is_control)
            .find_all()
    };
    let in_menu = |e: &ElementHandle| {
        e.accessible_label()
            .is_some_and(|label| MENU.contains(&label.as_str()))
    };
    if !dialog && found.iter().any(in_menu) {
        return found.into_iter().filter(in_menu).collect();
    }
    found
}

/// Everything that a person can see or hear.
fn picture(ui: &Desktop) -> Vec<String> {
    ElementQuery::from_root(ui)
        .match_predicate(|e| e.accessible_role().is_some())
        .find_all()
        .iter()
        .map(|e| {
            format!(
                "{:?} {:?} {:?} {:?} {:?}",
                e.accessible_role(),
                e.accessible_label(),
                e.accessible_value(),
                e.accessible_checked(),
                e.accessible_item_selected()
            )
        })
        .collect()
}

const STATES: &[State] = &[
    State {
        name: "VPN",
        prepare: |_| (),
        silent: &[],
    },
    State {
        name: "VPN in a narrow window",
        prepare: |ui| ui.window().set_size(slint::LogicalSize::new(380., 4000.)),
        silent: &[],
    },
    State {
        name: "VPN without profiles",
        prepare: |ui| ui.set_profiles(Default::default()),
        silent: &[],
    },
    State {
        name: "VPN with latency",
        prepare: |ui| {
            ui.set_latency(Rc::new(slint::VecModel::from(vec![42, -1, -2])).into());
            ui.set_checking(true);
        },
        silent: &[],
    },
    State {
        name: "VPN connecting",
        prepare: |ui| ui.set_phase(Phase::Connecting),
        // #1029: a row does not say why it cannot be chosen now.
        silent: &[
            "Helsinki, VLESS",
            "Tokyo, SOCKS",
            "Mine, sing-box JSON",
            "Mode:",
        ],
    },
    State {
        name: "VPN connected",
        prepare: |ui| ui.set_phase(Phase::Connected),
        silent: &[
            "Helsinki, VLESS",
            "Tokyo, SOCKS",
            "Mine, sing-box JSON",
            "Mode:",
        ],
    },
    State {
        name: "waiting for the network",
        prepare: |ui| {
            ui.set_phase(Phase::Connecting);
            ui.set_network_waiting(true);
        },
        // The selected row is already the one that waits.
        silent: &["Helsinki, VLESS", "Mode:"],
    },
    State {
        name: "own JSON",
        prepare: |ui| ui.set_selected(2),
        // The document decides the mode.
        silent: &["Mode:"],
    },
    State {
        name: "import menu",
        prepare: |ui| go(ui, 0, &["Import profiles"]),
        silent: &[],
    },
    State {
        name: "failed connection",
        prepare: |ui| ui.set_notice(Notice::ConnectionFailed),
        silent: &[],
    },
    State {
        name: "key file",
        prepare: |ui| ui.set_notice(Notice::OfferKeyFile),
        silent: &[],
    },
    State {
        name: "backup",
        prepare: |ui| ui.set_storage_state(StorageState::Backup),
        silent: &[],
    },
    State {
        name: "backup question",
        prepare: |ui| {
            ui.set_storage_state(StorageState::Backup);
            go(ui, 0, &["Restore backup"]);
        },
        silent: &[],
    },
    State {
        name: "profile",
        prepare: |ui| go(ui, 0, &["Edit profile Helsinki"]),
        silent: &[],
    },
    State {
        name: "profile deletion",
        prepare: |ui| go(ui, 0, &["Edit profile Helsinki", "Delete…"]),
        silent: &[],
    },
    State {
        name: "share",
        prepare: |ui| go(ui, 0, &["Edit profile Helsinki", "Link or QR code…"]),
        silent: &[],
    },
    State {
        name: "subscriptions",
        prepare: |ui| {
            ui.set_subscriptions_open(true);
            settle();
            fill(ui, "New subscription name", "Work");
            fill(ui, "HTTPS URL", "https://example.org/token");
        },
        silent: &[],
    },
    State {
        name: "subscription removal",
        prepare: |ui| {
            ui.set_subscriptions_open(true);
            go(ui, 0, &["Remove with servers…"]);
        },
        silent: &[],
    },
    State {
        name: "OpenVPN login",
        prepare: |ui| ui.set_login_open(true),
        silent: &[],
    },
    State {
        name: "tools",
        prepare: |ui| go(ui, 1, &["Advanced", "Advanced"]),
        silent: &[],
    },
    State {
        name: "changed proxy",
        prepare: |ui| {
            go(ui, 1, &["Advanced"]);
            ui.set_tg_port("1500".into());
        },
        silent: &[],
    },
    State {
        name: "proxy key",
        prepare: |ui| go(ui, 1, &["Advanced", "Regenerate key"]),
        silent: &[],
    },
    State {
        name: "running tools",
        prepare: |ui| {
            ui.set_tg(true);
            ui.set_zap(true);
            go(ui, 1, &[]);
        },
        silent: &[],
    },
    State {
        name: "Mock tools",
        prepare: |ui| {
            ui.set_mock(true);
            go(ui, 1, &[]);
        },
        silent: &[],
    },
    State {
        name: "settings",
        prepare: |ui| {
            ui.set_own_xray("xray".into());
            go(ui, 2, &["Advanced"]);
            ui.set_draft_port("2080".into());
        },
        silent: &[],
    },
    State {
        name: "settings while connected",
        prepare: |ui| {
            ui.set_phase(Phase::Connected);
            go(ui, 2, &["Advanced"]);
        },
        silent: &[],
    },
    State {
        name: "report and update",
        prepare: |ui| {
            ui.set_diagnostic_text("report".into());
            ui.set_update_version("9.9".into());
            ui.set_update_state(UpdateState::Available);
            go(ui, 2, &["Request log"]);
        },
        silent: &[],
    },
    State {
        name: "damaged journal",
        prepare: |ui| {
            ui.set_recovery_state(RecoveryState::Invalid);
            go(ui, 2, &[]);
        },
        silent: &[],
    },
    State {
        name: "journal question",
        prepare: |ui| {
            ui.set_recovery_state(RecoveryState::Invalid);
            go(ui, 2, &["Start a new journal…"]);
        },
        silent: &[],
    },
    State {
        name: "AppImage",
        prepare: |ui| {
            ui.set_appimage(true);
            ui.set_helper_installed(true);
            go(ui, 2, &[]);
        },
        silent: &[],
    },
    State {
        name: "helper installation",
        prepare: |ui| {
            ui.set_appimage(true);
            go(ui, 2, &["Install service…"]);
        },
        silent: &[],
    },
    State {
        name: "helper removal",
        prepare: |ui| {
            ui.set_appimage(true);
            ui.set_helper_installed(true);
            go(ui, 2, &["Remove service…"]);
        },
        silent: &[],
    },
    State {
        name: "OpenVPN driver",
        prepare: |ui| go(ui, 2, &["Install driver…"]),
        silent: &[],
    },
    State {
        name: "migration",
        prepare: |ui| ui.set_migration_step(MigrationStep::Confirm),
        silent: &[],
    },
    State {
        name: "failed migration",
        prepare: |ui| ui.set_migration_step(MigrationStep::Failed),
        silent: &[],
    },
    State {
        name: "complete migration",
        prepare: |ui| ui.set_migration_step(MigrationStep::Complete),
        silent: &[],
    },
    State {
        name: "export",
        prepare: |ui| {
            ui.set_share_available(true);
            ui.set_transfer_step(1);
            settle();
            fill(ui, "Password", "fake-password");
            fill(ui, "Repeat password", "fake-password");
        },
        silent: &[],
    },
    State {
        name: "transfer password",
        prepare: |ui| {
            ui.set_transfer_step(2);
            settle();
            fill(ui, "Password", "fake-password");
        },
        silent: &[],
    },
    State {
        name: "import preview",
        prepare: |ui| {
            ui.set_transfer_preview(text_model(&["Helsinki · VLESS"]));
            ui.set_transfer_has_appearance(true);
            ui.set_transfer_step(3);
        },
        silent: &[],
    },
    State {
        name: "Android settings",
        prepare: |ui| {
            ui.set_windows(false);
            ui.set_android(true);
            go(ui, 2, &["Advanced"]);
        },
        silent: &[],
    },
];

pub(super) fn every_control_answers() {
    let state = |name| STATES.iter().find(|state| state.name == name).unwrap();
    let (ui, calls, _) = window(state("changed proxy"));
    ui.show_telegram(bydlo_runtime::tg_ws::Form {
        listen: "192.168.1.20".into(),
        ..Default::default()
    });
    ui.set_tg_listen("".into());
    ui.invoke_toggle_telegram_form();
    assert!(ui.get_tg_pending());
    ui.invoke_edit_telegram();
    assert!(ui.get_tg_listen().is_empty() && ui.get_tg_expanded());
    ui.invoke_toggle_telegram_form();
    ui.invoke_discard_telegram();
    assert_eq!(ui.get_tg_listen(), "192.168.1.20");
    assert!(!ui.get_tg_expanded());
    ui.invoke_toggle_telegram_form();
    ui.set_tg_listen("".into());
    ui.invoke_toggle_telegram_form();
    ui.invoke_submit_telegram();
    assert!(
        calls
            .borrow()
            .iter()
            .any(|s| s.starts_with("on_save_telegram"))
    );
    ui.show_telegram(Default::default());
    settle();
    assert!(!ui.get_tg_expanded());
    assert!(ui.get_tg_saved().listen.is_empty());
    ui.hide().unwrap();
    for (width, height) in [(320., 640.), (360., 640.), (320., 360.), (360., 360.)] {
        let (ui, _, _) = window(state("export"));
        ui.set_android(true);
        ui.global::<super::super::generated::Metrics>()
            .set_touch(true);
        ui.window().set_size(slint::LogicalSize::new(width, height));
        for (language, labels) in [
            (Language::Ru, ["Отмена", "Поделиться…", "Экспорт…"]),
            (Language::En, ["Cancel", "Share…", "Export…"]),
        ] {
            ui.apply_language(language).unwrap();
            settle();
            let rects = labels.map(|label| {
                let button = controls(&ui)
                    .into_iter()
                    .find(|e| e.accessible_label().is_some_and(|s| s == label))
                    .unwrap_or_else(|| panic!("{label}"));
                let (p, size) = (button.absolute_position(), button.size());
                assert!(
                    p.x >= 0.
                        && p.y >= 0.
                        && p.x + size.width <= width
                        && p.y + size.height <= height,
                    "{label} {p:?} {size:?}"
                );
                (p.x, p.y, p.x + size.width, p.y + size.height)
            });
            assert!(
                rects[1].3 <= rects[0].1 && rects[1].3 <= rects[2].1 && rects[0].2 <= rects[2].0
            );
        }
        ui.global::<super::super::generated::Metrics>()
            .set_touch(false);
        ui.hide().unwrap();
    }
    let mut problems = Vec::new();
    let mut called = BTreeSet::new();
    let mut callbacks = Vec::new();
    for state in STATES {
        let (ui, _, names) = window(state);
        callbacks = names;
        let count = controls(&ui).len();
        // The tabs stay, and every dialog can be closed.
        assert!(count > 0, "no controls in “{}”", state.name);
        ui.hide().unwrap();
        for index in 0..count {
            let (ui, calls, _) = window(state);
            let list = controls(&ui);
            let Some(control) = list.get(index) else {
                problems.push(format!(
                    "{}: the controls changed by themselves",
                    state.name
                ));
                break;
            };
            let label = control.accessible_label().unwrap_or_default().to_string();
            let current = ["VPN", "Tools", "Settings"][ui.get_page() as usize];
            let expected = label == current || state.silent.iter().any(|s| label.starts_with(s));
            let before = picture(&ui);
            control.mock_single_click(PointerEventButton::Left);
            settle();
            let mut answered = !calls.borrow().is_empty() || picture(&ui) != before;
            let mut how = "does nothing";
            if !answered && !expected {
                control.invoke_accessible_default_action();
                settle();
                if !calls.borrow().is_empty() || picture(&ui) != before {
                    how = "answers a screen reader but not a click";
                }
            } else if expected {
                // A listed control that answers again must leave the list.
                answered = label == current || !answered;
                how = "is listed as silent but answers";
            }
            if !answered {
                problems.push(format!("{}: “{label}” {how}", state.name));
            }
            for call in calls.borrow().iter() {
                called.extend(call.split(' ').next().map(str::to_owned));
            }
            ui.hide().unwrap();
        }
    }
    for name in callbacks {
        if !called.contains(name) {
            problems.push(format!("no control reaches {name}"));
        }
    }
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
}
