//! Versioned messages between the BYDLO app and the privileged helper (ADR-0004).
//!
//! The helper accepts only the operations defined here; the protocol itself arrives with issue #558.

/// Protocol version. Bumped on every incompatible message change; app and helper must match.
pub const PROTOCOL_VERSION: u32 = 0;
