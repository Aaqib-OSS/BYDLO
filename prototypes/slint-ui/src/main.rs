//! BYDLO 0.9 UI prototype for ADR-0002. Throwaway code: it shows whether Slint fits, and is never moved
//! into the product. Everything is mock data; the prototype never touches the network or the system.
//!
//! Flags:
//!   --lang ru|en          interface language (default: ru)
//!   --screenshot <dir>    render PNG screenshots with the software renderer and exit (no window)
//!   --measure-startup     print the time until the event loop runs with the window shown, then exit

mod mock;
mod screenshots;
mod tray;

use std::time::Instant;

use slint::ComponentHandle;

slint::include_modules!();

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg_value = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let lang = arg_value("--lang").unwrap_or_else(|| "ru".to_owned());

    if let Some(dir) = arg_value("--screenshot") {
        return screenshots::render_all(std::path::Path::new(&dir));
    }

    let window = AppWindow::new()?;
    mock::install(&window, &lang);

    if args.iter().any(|a| a == "--measure-startup") {
        window.show()?;
        slint::Timer::single_shot(std::time::Duration::ZERO, move || {
            println!(
                "startup: {} ms until the event loop runs with the window shown",
                started.elapsed().as_millis()
            );
            let _ = slint::quit_event_loop();
        });
        slint::run_event_loop()?;
        return Ok(());
    }

    // Closing the window hides it; the tray keeps the app running. Without a tray, closing quits.
    let has_tray = tray::start(&window);
    window.window().on_close_requested(move || {
        if has_tray.get() {
            slint::CloseRequestResponse::HideWindow
        } else {
            let _ = slint::quit_event_loop();
            slint::CloseRequestResponse::HideWindow
        }
    });
    window.show()?;
    slint::run_event_loop_until_quit()?;
    Ok(())
}
