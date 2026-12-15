//! BYDLO desktop application. Desktop and CLI entry points.
//! Keep console diagnostics bilingual. Recovery can run before preferences are
//! loaded, and startup errors may prevent Slint from initializing translations.

mod components;
mod desktop;
mod tray;

use bydlo_runtime::{
    recovery::{self, Error, Resource},
    safety::SafetyPolicy,
};
use std::process::ExitCode;

fn main() -> std::process::ExitCode {
    let policy = SafetyPolicy::from_process();
    let mut args = std::env::args_os().skip(1);
    let action = args.next();
    if action.as_deref() == Some("--proxy-guardian".as_ref()) {
        return bydlo_runtime::engines::run_guardian(args.collect());
    }
    if action.as_deref() == Some("component".as_ref()) {
        return components::run(policy, args.collect());
    }
    if action.as_deref() == Some("settings".as_ref())
        && args.next().is_some_and(|a| a == "restore-network")
    {
        return recover(policy, true);
    }
    if action.is_none() {
        recover(policy, false);
    }
    match desktop::run(policy) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("Не удалось открыть интерфейс / Cannot open desktop UI");
            ExitCode::FAILURE
        }
    }
}
fn recover(policy: SafetyPolicy, manual: bool) -> ExitCode {
    let report = match recovery::restore_network(policy) {
        Ok(report) => report,
        Err(Error::Active) => {
            if manual {
                eprintln!("Сеанс активен, настройки сохранены / Active session left untouched");
            }
            return ExitCode::SUCCESS;
        }
        Err(Error::Unavailable) if !manual => return ExitCode::SUCCESS,
        Err(error) => {
            eprintln!(
                "{}",
                match error {
                    Error::Invalid =>
                        "Журнал повреждён или несовместим / Invalid or incompatible journal",
                    Error::Unavailable => "Восстановление отключено / Recovery disabled",
                    _ =>
                        "Не удалось восстановить сеть. Повторите попытку / Network recovery failed. Try again",
                }
            );
            return ExitCode::FAILURE;
        }
    };
    if manual && report.restored.is_empty() && report.skipped.is_empty() && report.retry.is_empty()
    {
        println!("Нечего восстанавливать / Nothing to restore");
    }
    for (label, items) in [
        ("Восстановлено / Restored", &report.restored),
        (
            "Пропущено, значение изменилось / Skipped, value changed",
            &report.skipped,
        ),
        ("Повторите восстановление / Retry recovery", &report.retry),
    ] {
        for resource in items {
            let item = match resource {
                Resource::Proxy => "Прокси / Proxy",
                Resource::Dns => "DNS",
                Resource::Route => "Маршрут / Route",
                Resource::Tun => "TUN",
            };
            println!("{label} — {item}");
        }
    }
    if report.retry.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
