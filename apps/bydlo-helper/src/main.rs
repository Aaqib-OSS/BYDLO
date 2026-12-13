//! BYDLO privileged helper (ADR-0004). It performs nothing yet: the IPC protocol and operations
//! arrive with issues #558 and #559. The safety policy is checked first so that the helper can
//! never act in a development or Mock session.

use std::process::ExitCode;

use bydlo_runtime::safety::{GuardedAction, SafetyPolicy};

fn main() -> ExitCode {
    if let Err(err) =
        SafetyPolicy::from_process().ensure_allowed(GuardedAction::PrivilegedOperation)
    {
        eprintln!("bydlo-helper: {err}");
        return ExitCode::from(2);
    }
    eprintln!(
        "bydlo-helper {}: not implemented yet",
        bydlo_runtime::VERSION
    );
    ExitCode::FAILURE
}
