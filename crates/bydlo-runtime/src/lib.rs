//! BYDLO orchestration: engines and their supervisor, Mock, safety policy, storage, network client.
//!
//! The UI talks only to this crate; it never starts processes or touches the OS directly.

#[cfg(not(target_os = "android"))]
pub mod amneziawg;
#[cfg(not(target_os = "android"))]
pub mod components;
#[cfg_attr(target_os = "android", path = "engines/shared.rs")]
pub mod engines;
pub mod safety;
#[cfg(not(target_os = "android"))]
pub mod tg_ws;

pub use bydlo_core::{VERSION, limits::IMPORT_BYTES};
#[cfg(not(target_os = "android"))]
pub mod desktop;
#[cfg(not(target_os = "android"))]
pub mod migration;
#[cfg(not(target_os = "android"))]
pub mod network;
#[cfg(not(target_os = "android"))]
pub mod recovery;
#[cfg(not(target_os = "android"))]
pub mod storage;
#[cfg(not(target_os = "android"))]
pub mod vault;
#[cfg(not(target_os = "android"))]
pub mod zapret;
