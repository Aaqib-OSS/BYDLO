use bydlo_runtime::{
    components::{Component, Engine, Error},
    network::Client,
    safety::SafetyPolicy,
    storage::{Settings, Store},
};
use std::{ffi::OsString, path::Path, process::ExitCode};

const USAGE: &str = "bydlo component <sing-box|xray> <info|download|file PATH|offline DIR|remove>";

pub(super) fn run(policy: SafetyPolicy, args: Vec<OsString>) -> ExitCode {
    let [name, action, rest @ ..] = args.as_slice() else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    let engine = match name.to_str() {
        Some("sing-box") => Engine::SingBox,
        Some("xray") => Engine::Xray,
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    let Ok(store) = Store::local() else {
        eprintln!("Каталог данных недоступен / Data directory unavailable");
        return ExitCode::FAILURE;
    };
    let data = store.directory();
    let Ok(c) = Component::current(engine) else {
        eprintln!("Недоступно для этой платформы / Unsupported platform");
        return ExitCode::FAILURE;
    };
    println!(
        "{} {} · {} · {} B\n{}\nSHA-256 {}",
        name.to_string_lossy(),
        c.version(),
        c.license(),
        c.size(),
        c.url(),
        c.sha256()
    );
    let result = match (action.to_str(), rest) {
        (Some("info"), []) => {
            if c.resolve(data, None).is_ok() {
                println!("Установлен / Installed")
            } else {
                println!(
                    "Не установлен / Not installed\nbydlo component {} download",
                    name.to_string_lossy()
                )
            }
            return ExitCode::SUCCESS;
        }
        (Some("download"), []) => Client::online(policy)
            .map_err(Error::Download)
            .and_then(|mut client| c.download(data, &mut client, &Settings::default()))
            .map(drop),
        (Some("file"), [path]) => c.install_file(data, Path::new(path)).map(drop),
        (Some("offline"), [dir]) => c.install_offline(data, Path::new(dir)).map(drop),
        (Some("remove"), []) => c.remove(data),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = result {
        let message = match e {
            Error::Unsupported => "Компонент недоступен / Unsupported component",
            Error::Missing => "Компонент не найден / Missing component",
            Error::Integrity => "Размер или SHA-256 не совпадает / Size or SHA-256 mismatch",
            Error::Archive => "Некорректный архив / Invalid archive",
            Error::Storage(_) => "Проверьте путь и права доступа / Check path and permissions",
            Error::Download(_) => "Загрузка запрещена или не удалась / Download disabled or failed",
        };
        eprintln!("{message}");
        return ExitCode::FAILURE;
    }
    println!("Готово / Done");
    ExitCode::SUCCESS
}
