//! Pure BYDLO logic: profile model, import, engine config generation and redaction.
//!
//! This crate performs no I/O and has no async code, so everything in it is testable with
//! plain unit, snapshot, property and fuzz tests. It depends on no other project crate.

/// Application version, shared by every binary.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod config_import;
pub mod engine;
pub mod generate;
pub mod import;
pub mod legacy04;
pub mod openvpn;
pub mod profile;
pub mod redaction;
pub mod tunnel_import;
pub mod zapret;
