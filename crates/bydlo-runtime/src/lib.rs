//! BYDLO orchestration: engines and their supervisor, Mock, safety policy, storage, network client.
//!
//! The UI talks only to this crate; it never starts processes or touches the OS directly.

pub mod amneziawg;
pub mod components;
pub mod engines;
pub mod safety;
pub mod tg_ws;

pub use bydlo_core::{VERSION, color, limits::IMPORT_BYTES};
pub mod desktop;
pub mod migration;
pub mod network;
pub mod recovery;
pub mod storage;
pub mod vault;
pub mod zapret;
