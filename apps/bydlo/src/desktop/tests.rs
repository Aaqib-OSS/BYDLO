use super::*;
use super::{
    generated::ProfileRow,
    import::{Import, ProfileUpdate},
    tools::{telegram, zapret},
};

fn snapshot(ui: &Desktop, shot: i32, width: f32, height: f32) {
    ui.window().set_size(slint::LogicalSize::new(width, height));
    slint::platform::update_timers_and_animations();
    // Advance the mock clock through both the page change and its transition.
    i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(32));
    slint::platform::update_timers_and_animations();
    i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(300));
    slint::platform::update_timers_and_animations();
    let image = ui.window().take_snapshot().unwrap();
    assert_eq!(
        (image.width(), image.height()),
        (width as u32, height as u32)
    );
    if let Some(dir) = std::env::var_os("BYDLO_SCREENSHOTS") {
        let path = std::path::PathBuf::from(dir).join(format!("desktop-{shot}.png"));
        let mut encoder = png::Encoder::new(
            std::fs::File::create(path).unwrap(),
            image.width(),
            image.height(),
        );
        encoder.set_color(png::ColorType::Rgba);
        encoder
            .write_header()
            .unwrap()
            .write_image_data(image.as_bytes())
            .unwrap();
    }
}

/// Positions that must not move when the connection phase changes (#669).
fn layout(ui: &Desktop, width: f32, height: f32) -> Vec<(f32, f32, f32, f32)> {
    use i_slint_backend_testing::ElementHandle;
    ui.window().set_size(slint::LogicalSize::new(width, height));
    slint::platform::update_timers_and_animations();
    let wide = width >= 740.;
    let ids = [
        "Desktop::dial",
        if wide {
            "Desktop::routes"
        } else {
            "Desktop::footer"
        },
    ];
    ids.iter()
        .map(|id| {
            let element = ElementHandle::find_by_element_id(ui, id)
                .next()
                .unwrap_or_else(|| panic!("{id} at {width}x{height}"));
            let (p, s) = (element.absolute_position(), element.size());
            (p.x, p.y, s.width, s.height)
        })
        .collect()
}

fn click(ui: &Desktop, x: f32, y: f32) {
    use slint::platform::{PointerEventButton, WindowEvent};
    let position = slint::LogicalPosition::new(x, y);
    let button = PointerEventButton::Left;
    ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position });
    ui.window()
        .dispatch_event(WindowEvent::PointerPressed { position, button });
    i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(50));
    ui.window()
        .dispatch_event(WindowEvent::PointerReleased { position, button });
}

#[test]
fn mock_desktop_session() {
    use i_slint_backend_testing::{TestingBackend, TestingBackendOptions};
    slint::platform::set_platform(Box::new(TestingBackend::new(TestingBackendOptions {
        mock_time: true,
        threading: false,
        renderer_name: Some("software".into()),
    })))
    .unwrap();
    let runtime = Runtime::new().unwrap();
    let _guard = runtime.enter();
    let policy = SafetyPolicy::from_sources(|_| None, ["--mock"]);
    let ui = Desktop::new().unwrap();
    assert!(!ui.get_autostart_available());
    assert_eq!(
        desktop::autostart_enabled(policy).unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    let imported = Settings {
        language: Some(AppLanguage::En),
        theme: Theme::Dark,
        accent: Accent::JADE,
        ..Settings::default()
    };
    ui.configure(&imported).unwrap();
    assert_eq!(ui.get_status(), "Disconnected");
    assert_eq!(ui.prefs(), imported);
    assert_eq!(ui.get_app_version(), bydlo_runtime::VERSION);
    ui.set_nix_package(true);
    assert!(ui.get_nix_update().contains("To update"));
    ui.apply_language(Language::Ru).unwrap();
    assert!(ui.get_nix_update().contains("Для обновления"));
    ui.apply_language(Language::En).unwrap();
    ui.set_nix_package(false);
    assert!(ui.get_nix_update().is_empty());
    // #702: the mode switch, device-only protocols and platforms without TUN.
    let rows = |protocol: &str| -> slint::ModelRc<ProfileRow> {
        Rc::new(slint::VecModel::from(vec![ProfileRow {
            name: "P".into(),
            protocol: protocol.into(),
        }]))
        .into()
    };
    ui.set_selected(0);
    ui.set_profiles(rows("VLESS"));
    ui.set_device_mode_available(true);
    assert!(!ui.get_device_active());
    ui.set_device_mode(true);
    assert!(ui.get_device_active());
    assert!(ui.prefs().device_mode);
    ui.set_device_mode(false);
    for protocol in ["OpenVPN", "AmneziaWG"] {
        ui.set_profiles(rows(protocol));
        assert!(ui.get_device_active(), "{protocol} is device-only");
    }
    ui.set_profiles(rows("VLESS"));
    ui.set_device_mode_available(false);
    ui.set_device_mode(true);
    assert!(!ui.get_device_active(), "no TUN on this platform");
    ui.set_device_mode(false);
    ui.set_device_mode_available(desktop::DEVICE_MODE);
    ui.set_profiles(Default::default());
    ui.set_notice(Notice::HelperRequired);
    assert!(ui.get_connection_error());
    ui.set_notice(Notice::VersionMismatch);
    assert!(ui.get_connection_error());
    ui.set_notice(Notice::None);
    // Every engine of this platform is listed with its version and license, never a URL.
    let rows = super::components::rows();
    assert_eq!(slint::Model::row_count(&ui.get_components()), rows.len());
    for id in [Id::SingBox, Id::Xray] {
        let package = Package::current(id).unwrap();
        assert!(
            rows.iter()
                .any(|row| row.details.contains(package.version())
                    && row.details.contains(package.license())
                    && !row.details.contains("https://"))
        );
    }
    // A test binary has no release archive next to it.
    assert!(rows.iter().all(|row| !row.bundled));
    ui.configure(&Settings::default()).unwrap();
    assert_eq!(ui.get_status(), "Отключено");
    let request = Request {
        time: std::time::UNIX_EPOCH + Duration::from_secs(3723),
        purpose: Purpose::Latency,
        host: "example.org".into(),
    };
    assert_eq!(
        format_request(&ui, &request),
        "01:02:03 UTC · Задержка · example.org"
    );
    assert_eq!(ui.menu().labels, ["Открыть", "Подключить", "Выйти"]);
    ui.invoke_select_language(Language::En);
    assert_eq!(ui.get_status(), "Disconnected");
    assert_eq!(ui.prefs().language, Some(AppLanguage::En));
    assert_eq!(
        format_request(&ui, &request),
        "01:02:03 UTC · Latency · example.org"
    );
    assert_eq!(ui.menu().labels, ["Open", "Connect", "Quit"]);
    ui.invoke_select_language(Language::Ru);
    assert_eq!(ui.get_status(), "Отключено");
    assert_eq!(ui.prefs().language, Some(AppLanguage::Ru));
    ui.set_mock(true);
    ui.set_windows(true);
    let mut vpn = Vpn::default();
    assert!(!ui.menu().enabled);
    assert_eq!(ui.get_phase(), Phase::Idle);
    assert_eq!(ui.get_notice(), Notice::None);
    // A late import result must preserve both session and preference errors.
    for notice in [Notice::ConnectionFailed, Notice::PreferencesSaveFailed] {
        ui.set_notice(notice);
        assert_eq!(
            ui.get_connection_error(),
            notice == Notice::ConnectionFailed
        );
        ui.apply_profiles(&mut vpn, Err(Notice::InvalidSubscription));
        assert_eq!(ui.get_notice(), notice);
    }
    ui.set_notice(Notice::None);
    vpn.profiles
        .append(
            desktop::parse_subscription(
                "socks://example.org:1080#Helsinki\nsocks://example.net:1080#Tokyo",
            )
            .unwrap(),
        )
        .unwrap();
    ui.show_profiles(&vpn.profiles, 0);
    ui.set_selected(1);
    ui.show().unwrap();

    let store = Store::at("unused".into());
    ui.set_selected(2);
    assert!(!ui.menu().enabled);
    ui.set_selected(1);
    ui.set_loading(true);
    assert!(!ui.menu().enabled);
    ui.set_loading(false);
    ui.set_theme(2);
    assert!(ui.menu().enabled);
    let sizes = [(820., 580.), (1000., 660.), (380., 660.), (420., 640.)];
    let idle: Vec<_> = sizes.iter().map(|&(w, h)| layout(&ui, w, h)).collect();
    // Moved strings keep their translation (the context is the component name).
    assert!(
        i_slint_backend_testing::ElementHandle::find_by_accessible_label(&ui, "Маршрутизация")
            .next()
            .is_some()
    );
    let stable = |ui: &Desktop| {
        for (&(w, h), before) in sizes.iter().zip(&idle) {
            assert_eq!(&layout(ui, w, h), before, "{:?} at {w}x{h}", ui.get_phase());
        }
    };
    vpn.toggle(&ui, policy, &store);
    assert_eq!(ui.get_phase(), Phase::Connecting);
    stable(&ui);
    snapshot(&ui, 14, 820., 580.);
    for _ in 0..100 {
        vpn.poll(&ui);
        if ui.get_phase() == Phase::Connected {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(ui.get_phase(), Phase::Connected);
    stable(&ui);
    assert_eq!(ui.get_received(), "—");
    assert_eq!(ui.get_sent(), "—");
    assert_eq!(ui.menu().labels[1], "Отключить");
    let tg = telegram(&ui, policy, None, RequestLog::default());
    ui.invoke_telegram();
    assert!(ui.get_tg() && tg.borrow().is_none());
    let zap = zapret(&ui);
    ui.invoke_zapret();
    zap(&ui);
    assert!(ui.get_zap() && !ui.get_zap_busy());
    ui.invoke_zapret();
    assert!(!ui.get_zap());
    for shot in (0..9).chain(16..19) {
        let (width, height) = match shot {
            0..=2 => (1000., 660.),
            16..=18 => (820., 580.),
            3..=5 => (380., 580.),
            _ => (420., 640.),
        };
        let page = if shot >= 16 { shot - 16 } else { shot % 3 };
        ui.set_page(page);
        let language = if (3..6).contains(&shot) {
            Language::En
        } else {
            Language::Ru
        };
        ui.invoke_select_language(language);
        assert_eq!(
            ui.menu().labels[1],
            if language == Language::En {
                "Disconnect"
            } else {
                "Отключить"
            }
        );
        ui.set_theme(if shot < 3 || shot == 6 { 2 } else { 1 });
        snapshot(&ui, shot, width, height);
    }
    ui.set_page(0);
    let chosen = Rc::new(std::cell::Cell::new(-1));
    let selection = chosen.clone();
    ui.on_import_source(move |i| selection.set(i));
    for (shot, w, h, x, y, source) in [
        (20, 820., 580., 776., 99., 0),
        (21, 380., 580., 348., 309., 1),
        (22, 420., 640., 388., 339., 2),
    ] {
        ui.set_theme(if shot == 20 {
            2
        } else if shot == 21 {
            1
        } else {
            0
        });
        ui.invoke_select_language(if shot == 22 {
            Language::En
        } else {
            Language::Ru
        });
        ui.set_tinted(shot == 22);
        snapshot(&ui, shot + 3, w, h);
        click(&ui, x, y);
        snapshot(&ui, shot, w, h);
        click(&ui, x - 75., y + 71. + 36. * source as f32);
        assert_eq!(chosen.get(), source);
    }
    ui.invoke_select_language(Language::Ru);
    ui.set_tinted(false);
    ui.set_theme(2);
    let session = vpn.session.as_ref().unwrap().task.id();
    for (input, notice, count) in [
        ("socks://example.com:1080#Test", Notice::ProfilesAdded, 3),
        (
            "socks://example.com:1080#Test",
            Notice::DuplicateProfiles,
            3,
        ),
        ("invalid", Notice::InvalidSubscription, 3),
        (
            "socks://example.com:1080#Test\ninvalid\nsocks://example.org:1234#Other",
            Notice::EntriesSkipped,
            4,
        ),
    ] {
        ui.set_loading(true);
        assert!(ui.menu().enabled);
        let result = ProfileUpdate::prepare(
            vpn.profiles.clone(),
            None,
            Import::Clipboard(input.into()),
            Some(ui.get_selected() as usize),
        );
        ui.apply_profiles(&mut vpn, result);
        vpn.poll(&ui);
        assert_eq!(ui.get_phase(), Phase::Connected);
        assert_eq!(ui.get_selected(), 1);
        assert_eq!(vpn.profiles.labels().len(), count);
        assert_eq!(ui.get_notice(), notice);
        assert_eq!(vpn.session.as_ref().unwrap().task.id(), session);
        if notice == Notice::ProfilesAdded {
            snapshot(&ui, 26, 820., 580.);
        }
    }
    ui.set_notice(Notice::None);
    ui.invoke_telegram();
    assert!(!ui.get_tg());
    vpn.toggle(&ui, policy, &store);
    assert_eq!(ui.get_phase(), Phase::Stopping);
    ui.set_page(0);
    stable(&ui);
    ui.set_theme(2);
    snapshot(&ui, 15, 380., 660.);
    assert!(!ui.menu().enabled);
    for _ in 0..100 {
        vpn.poll(&ui);
        if ui.get_phase() == Phase::Idle {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(ui.get_phase(), Phase::Idle);
    assert_eq!(ui.get_notice(), Notice::None);
    ui.set_page(0);
    ui.set_theme(2);
    snapshot(&ui, 12, 880., 600.);
    snapshot(&ui, 13, 380., 708.);
    snapshot(&ui, 27, 600., 640.);
    // Android hit targets (#675): 48 px, and the layout still fits a phone.
    ui.global::<super::generated::Metrics>().set_touch(true);
    snapshot(&ui, 28, 380., 720.);
    let add = i_slint_backend_testing::ElementHandle::find_by_element_id(&ui, "Desktop::add")
        .next()
        .unwrap();
    assert_eq!((add.size().width, add.size().height), (48., 48.));
    ui.set_page(2);
    snapshot(&ui, 29, 380., 720.);
    // .bydlo transfer sheets (#700): export form and import preview.
    ui.set_transfer_step(1);
    snapshot(&ui, 40, 380., 720.);
    ui.set_transfer_preview(
        std::rc::Rc::new(slint::VecModel::from(vec![
            slint::SharedString::from("Helsinki · SOCKS"),
            slint::SharedString::from("Tokyo · VLESS"),
        ]))
        .into(),
    );
    ui.set_transfer_has_appearance(true);
    ui.set_transfer_step(3);
    snapshot(&ui, 41, 600., 640.);
    ui.invoke_cancel_transfer();
    ui.set_transfer_step(0);
    ui.set_page(0);
    ui.global::<super::generated::Metrics>().set_touch(false);
    // Any accent colour (#680): live edits wait for six digits, Enter
    // reports a bad value, and the saved seed keeps the exact text.
    let before = ui.prefs().accent;
    assert!(!ui.invoke_pick_accent("#1b6".into(), true));
    assert!(!ui.invoke_pick_accent("teal".into(), false));
    assert_eq!(ui.prefs().accent, before);
    assert!(ui.invoke_pick_accent("FFFF00".into(), true));
    assert_eq!(ui.get_accent_hex(), "#ffff00");
    assert_eq!(
        ui.prefs().accent,
        Accent(bydlo_runtime::color::Rgb(255, 255, 0))
    );
    // Pure yellow is darkened for light surfaces and kept readable.
    let light = ui.get_accent_light();
    assert!(light.red() == light.green() && light.blue() == 0 && light.red() < 200);
    ui.set_page(2);
    ui.set_theme(2);
    snapshot(&ui, 30, 820., 760.);
    assert!(ui.invoke_pick_accent("#b82b66".into(), false));
    ui.set_theme(1);
    snapshot(&ui, 31, 380., 760.);
    assert!(ui.invoke_pick_accent("#6d50cf".into(), false));
    assert_eq!(ui.prefs().accent, Accent::IRIS);
    ui.set_page(0);
    let result = ProfileUpdate::prepare(
        vpn.profiles.clone(),
        None,
        Import::Clipboard("socks://example.net:1234#Offline".into()),
        None,
    );
    ui.apply_profiles(&mut vpn, result);
    assert_eq!(ui.get_selected(), 4);
    assert_eq!(ui.get_notice(), Notice::None);
    ui.set_selected(1);
    ui.set_notice(Notice::ConnectionFailed);
    snapshot(&ui, 19, 740., 580.);
    ui.set_notice(Notice::None);
    ui.set_theme(1);
    snapshot(&ui, 9, 1000., 660.);
    ui.set_profiles(
        Rc::new(slint::VecModel::from(vec![ProfileRow {
            name: "A".repeat(80).into(),
            protocol: "SOCKS".into(),
        }]))
        .into(),
    );
    ui.set_selected(0);
    ui.set_notice(Notice::ProxyRecoveryRequired);
    snapshot(&ui, 10, 380., 580.);
    ui.set_profiles(Default::default());
    ui.set_notice(Notice::None);
    assert!(!ui.menu().enabled);
    snapshot(&ui, 11, 380., 580.);
    ui.show_profiles(&vpn.profiles, 0);
    for _ in 0..25 {
        vpn.toggle(&ui, policy, &store);
        assert_eq!(ui.menu().labels[1], "Отключить");
        vpn.toggle(&ui, policy, &store);
        for _ in 0..100 {
            vpn.poll(&ui);
            if vpn.session.is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(vpn.session.is_none() && vpn.previous.is_none());
        assert_eq!(ui.menu().labels[1], "Подключить");
    }
    let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    let conf = format!(
        "[Interface]\nPrivateKey={key}\nAddress=10.8.0.2/32\nJc=3\n[Peer]\nPublicKey={key}\nEndpoint=vpn.example.org:51820\nAllowedIPs=0.0.0.0/0\n"
    );
    let update = ProfileUpdate::prepare(vpn.profiles.clone(), None, Import::Clipboard(conf), None);
    ui.apply_profiles(&mut vpn, update);
    assert_eq!(
        vpn.profiles.labels().nth(ui.get_selected() as usize),
        Some(("vpn.example.org".into(), "AmneziaWG"))
    );
    vpn.toggle(&ui, policy, &store);
    for _ in 0..100 {
        vpn.poll(&ui);
        if ui.get_phase() == Phase::Connected {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(ui.get_phase(), Phase::Connected);
    assert!(vpn.log.snapshot_since(0).is_none());
    vpn.stop(&runtime);
    ui.hide().unwrap();
    let weak = ui.as_weak();
    drop(ui);
    assert!(weak.upgrade().is_none());
}
