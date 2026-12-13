//! BYDLO desktop application. The UI arrives with issue #543; until then the binary only reports
//! how the session would run.

use bydlo_runtime::safety::SafetyPolicy;

fn main() {
    let policy = SafetyPolicy::from_process();
    eprintln!(
        "BYDLO {}: no UI yet (engine mode: {:?}, safety lock: {})",
        bydlo_runtime::VERSION,
        policy.engine_mode(),
        if policy.is_safe_dev() { "on" } else { "off" },
    );
}
