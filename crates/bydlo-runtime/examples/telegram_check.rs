//! Interactive maintainer check only. Never run this example in CI or agent sessions.
use bydlo_runtime::{
    safety::{GuardedAction, SafetyPolicy},
    tg_ws::{Config, Stats, TgWsProxy},
};
use std::{
    error::Error,
    io::{self, IsTerminal, Write},
    sync::atomic::Ordering::Relaxed,
};

fn read_command() -> io::Result<Option<String>> {
    let mut line = String::new();
    Ok((io::stdin().read_line(&mut line)? != 0).then(|| line.trim().to_lowercase()))
}

#[derive(PartialEq, Eq)]
enum Start {
    Import,
    Manual,
    Cancel,
}

fn start_choice(command: Option<&str>) -> Start {
    match command {
        Some("" | "open") => Start::Import,
        Some("start") => Start::Manual,
        _ => Start::Cancel,
    }
}

fn open_telegram(link: &str) {
    // Only pass TgWsProxy::link() to the registered handler. Launcher errors may include the key.
    if open::that(link).is_ok() {
        eprintln!(
            "Подтвердите подключение в Telegram. Если окно не появилось, введите open или key."
        );
    } else {
        eprintln!(
            "Не удалось открыть Telegram. Запустите Telegram Desktop и введите open или добавьте прокси вручную через key."
        );
    }
}

fn report(stats: &Stats) {
    eprintln!(
        "Клиентов сейчас {} | WSS {} | отправлено {} Б | получено {} Б | ошибки маршрутов {} | ошибки сеансов {}",
        stats.active.load(Relaxed),
        stats.ws.load(Relaxed),
        stats.bytes_up.load(Relaxed),
        stats.bytes_down.load(Relaxed),
        stats.route_errors.load(Relaxed),
        stats.errors.load(Relaxed),
    );
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        eprintln!("Для проверки нужен интерактивный терминал без перенаправления ввода и ошибок.");
        return;
    }
    if let Err(error) = run().await {
        eprintln!("Проверка остановлена. {error}\nНажмите Enter для выхода.");
        let _ = read_command();
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    let policy = SafetyPolicy::from_process();
    policy.ensure_allowed(GuardedAction::StartEngine)?;
    eprintln!("BYDLO · Ручная проверка Telegram Desktop через WSS");
    eprintln!("Только этот компьютер. Запасные маршруты и обновление доменов отключены.");
    eprintln!("Enter — запустить и открыть импорт в Telegram Desktop");
    eprintln!("start — только запустить прокси · q — выйти");
    let choice = start_choice(read_command()?.as_deref());
    if choice == Start::Cancel {
        return Ok(());
    }
    let config = Config {
        port: 0,
        tcp_fallback: false,
        ..Config::default()
    };
    let proxy = TgWsProxy::bind_with_config(&policy, config, TgWsProxy::generate_secret()?).await?;
    let port = proxy.port()?;
    let link = proxy.link()?;
    let stats = proxy.stats();
    let live = stats.clone();
    eprintln!("Telegram Desktop · MTProto · сервер 127.0.0.1 · порт {port}");
    eprintln!("open — открыть в Telegram · Enter — статистика · stop — остановить");
    eprintln!("key — показать секрет для ручного ввода");
    eprintln!("Не отправляйте секрет в чат и не включайте запись экрана.");
    let (stop, stopped) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("manual-input".into())
        .spawn(move || {
            if choice == Start::Import {
                open_telegram(link.expose());
            }
            while let Ok(Some(command)) = read_command() {
                match command.as_str() {
                    "stop" => break,
                    "open" => open_telegram(link.expose()),
                    "key" => {
                        if let Some((_, key)) = link.expose().rsplit_once("&secret=") {
                            // Do not hold the stderr lock while the runtime handles clients.
                            let mut terminal = io::stderr();
                            let _ = write!(terminal, "{key}");
                            let _ = terminal.flush();
                            let action = read_command();
                            let _ = writeln!(
                                terminal,
                                "\x1b[1A\r\x1b[2KEnter — статистика, stop — остановить."
                            );
                            if !matches!(action, Ok(Some(ref value)) if value != "stop") {
                                break;
                            }
                        }
                    }
                    "" => report(&live),
                    _ => eprintln!("open — открыть в Telegram · key — секрет · Enter — статистика · stop — остановить"),
                }
            }
            let _ = stop.send(());
        })?;
    let result = proxy
        .serve(
            async {
                let _ = stopped.await;
            },
            |host| eprintln!("Подключение WSS к {host}"),
            |error| eprintln!("Ошибка сеанса. {error}"),
        )
        .await;
    report(&stats);
    result?;
    eprintln!("Проверка завершена. Восстановите прежние настройки Telegram.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_explicit_import_choices_open_telegram() {
        for command in [Some(""), Some("open")] {
            assert!(start_choice(command) == Start::Import);
        }
        assert!(start_choice(Some("start")) == Start::Manual);
        for command in [None, Some("q"), Some("key"), Some("unexpected")] {
            assert!(start_choice(command) == Start::Cancel);
        }
    }
}
