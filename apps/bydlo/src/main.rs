//! BYDLO desktop application. Component management is available before the GUI (#543).

mod components;

use bydlo_runtime::safety::SafetyPolicy;

fn main() -> std::process::ExitCode {
    let policy = SafetyPolicy::from_process();
    let mut args = std::env::args_os().skip(1);
    if args.next().is_some_and(|arg| arg == "component") {
        return components::run(policy, args.collect());
    }
    eprintln!(
        "BYDLO {}: no UI yet (engine mode: {:?}, safety lock: {})",
        bydlo_runtime::VERSION,
        policy.engine_mode(),
        if policy.is_safe_dev() { "on" } else { "off" },
    );
    std::process::ExitCode::SUCCESS
}
