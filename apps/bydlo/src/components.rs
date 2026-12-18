//! `bydlo component <id>`: what the release archive carries (ADR-0013). Nothing is installed or downloaded.
use bydlo_runtime::components::{Engine, Package};
use std::{ffi::OsString, process::ExitCode};

const USAGE: &str = "bydlo component <sing-box|xray>";

pub(super) fn run(args: Vec<OsString>) -> ExitCode {
    let [name] = args.as_slice() else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    let Some(Ok(engine)) = name.to_str().map(str::parse::<Engine>) else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    let Ok(c) = Package::current(engine.into()) else {
        eprintln!("Недоступно для этой платформы / Unsupported platform");
        return ExitCode::FAILURE;
    };
    println!(
        "{} {} · {}\n{}\nSHA-256 {}",
        name.to_string_lossy(),
        c.version(),
        c.license(),
        c.filename(),
        c.sha256()
    );
    if c.is_bundled() {
        println!("В комплекте / Included");
        ExitCode::SUCCESS
    } else {
        println!("Нет в этой сборке / Not in this build");
        ExitCode::FAILURE
    }
}
