//! Android preview of the shared Slint window.
#![cfg(any(target_os = "android", test))]

use bydlo_runtime::{
    engines::{Engine, MockEngine, State},
    safety::{EngineMode, SafetyPolicy},
};
use slint::{ComponentHandle, ModelRc, VecModel};
use std::cell::RefCell;

// Only the bindings produced by slint-build use these patterns.
#[allow(
    unreachable_pub,
    missing_debug_implementations,
    clippy::unwrap_used,
    clippy::todo
)]
mod generated {
    slint::include_modules!();
}
use generated::{Desktop, Phase, ProfileRow};

mod transfer;

/// Saved profiles and `.bydlo` transfer (ADR-0014). The preview connects only the mock
/// engine, but it keeps imported profiles in the app's private storage with the secret store
/// key in Android Keystore. Returns the timer that must live as long as the window.
#[cfg(target_os = "android")]
fn storage(
    ui: &Desktop,
    store: bydlo_runtime::storage::Store,
    documents: std::rc::Rc<dyn transfer::Documents>,
) -> Option<slint::Timer> {
    use bydlo_runtime::profiles::Profiles;
    let profiles = match Profiles::load(&store) {
        Ok(profiles) => profiles,
        Err(_) => {
            ui.set_notice(generated::Notice::ProfileStorageFailed);
            return None;
        }
    };
    if profiles.labels().next().is_some() {
        transfer::show_profiles(ui, &profiles);
    }
    Some(transfer::bind(
        ui,
        std::sync::Arc::new(store),
        std::rc::Rc::new(RefCell::new(profiles)),
        documents,
    ))
}

fn preview(policy: SafetyPolicy) -> Result<Desktop, slint::PlatformError> {
    if policy.engine_mode() != EngineMode::Mock {
        return Err(slint::PlatformError::Other("Mock Mode required".into()));
    }
    let ui = Desktop::new()?;
    ui.set_preview(true);
    ui.set_mock(true);
    ui.set_safe(policy.is_safe_dev());
    ui.set_app_version(bydlo_runtime::VERSION.into());
    ui.set_profiles(ModelRc::new(VecModel::from(vec![ProfileRow {
        name: "BYDLO".into(),
        protocol: "MOCK".into(),
    }])));
    ui.set_selected(0);
    let weak = ui.as_weak();
    ui.on_select_language(move |language| {
        let Some(ui) = weak.upgrade() else { return };
        let locale = match language {
            generated::Language::Ru => "ru",
            generated::Language::En => "en",
        };
        if slint::select_bundled_translation(locale).is_ok() {
            ui.set_language(language);
        } else {
            ui.set_notice(generated::Notice::LanguageSwitchFailed);
        }
    });
    ui.invoke_select_language(generated::Language::Ru);
    let engine = RefCell::new(MockEngine::default());
    let weak = ui.as_weak();
    ui.on_toggle(move || {
        let Some(ui) = weak.upgrade() else { return };
        let mut engine = engine.borrow_mut();
        let state = engine.state();
        if *state.borrow() == State::Running {
            engine.stop_simulation();
        } else if engine.start_simulation().is_err() {
            ui.set_notice(generated::Notice::ConnectionFailed);
        }
        ui.set_phase(if *state.borrow() == State::Running {
            Phase::Connected
        } else {
            Phase::Idle
        });
    });
    Ok(ui)
}

// NativeActivity loads this cdylib via JNI. android-activity requires this unique symbol.
#[cfg(target_os = "android")]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
fn android_main(app: slint::android::AndroidApp) {
    if slint::android::init(app).is_err() {
        return;
    }
    // Storage and the secret store report their own errors when opened.
    let ready = bydlo_runtime::init_android().is_ok();
    if let Ok(ui) = preview(SafetyPolicy::from_process()) {
        let store = ready
            .then(bydlo_runtime::storage::Store::local)
            .and_then(Result::ok);
        let _timer =
            store.and_then(|store| storage(&ui, store, std::rc::Rc::new(transfer::Activity)));
        let _ = ui.run();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use slint::platform::{PointerEventButton, WindowEvent};

    /// One testing backend for every test of this crate.
    pub(crate) fn platform() {
        use i_slint_backend_testing::{TestingBackend, TestingBackendOptions};
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            slint::platform::set_platform(Box::new(TestingBackend::new(TestingBackendOptions {
                mock_time: true,
                threading: false,
                renderer_name: Some("software".into()),
            })))
            .unwrap();
        });
    }

    #[test]
    fn preview_requires_mock_and_navigates_while_connected() {
        platform();
        assert!(preview(SafetyPolicy::from_sources(|_| None, [] as [&str; 0])).is_err());
        let ui = preview(SafetyPolicy::from_sources(|_| None, ["--mock"])).unwrap();
        ui.window().set_size(slint::LogicalSize::new(390., 780.));
        ui.show().unwrap();
        assert!(ui.get_mock() && ui.get_can_toggle());
        assert_eq!(ui.get_language(), generated::Language::Ru);
        ui.invoke_select_language(generated::Language::En);
        assert_eq!(ui.get_language(), generated::Language::En);
        assert_eq!(ui.get_phase(), Phase::Idle);
        ui.invoke_toggle();
        assert_eq!(ui.get_phase(), Phase::Connected);
        for (x, page) in [(195., 1), (325., 2), (65., 0)] {
            let position = slint::LogicalPosition::new(x, 754.);
            let button = PointerEventButton::Left;
            ui.window()
                .dispatch_event(WindowEvent::PointerMoved { position });
            ui.window()
                .dispatch_event(WindowEvent::PointerPressed { position, button });
            ui.window()
                .dispatch_event(WindowEvent::PointerReleased { position, button });
            assert_eq!(ui.get_page(), page);
            assert_eq!(ui.get_phase(), Phase::Connected);
        }
        ui.invoke_toggle();
        assert_eq!(ui.get_phase(), Phase::Idle);
        transfer::tests::opened_files_start_the_password_step_and_save_results_end_the_export();
        transfer::tests::bound_sheet_opens_the_picker_and_polls_events();
    }
}
