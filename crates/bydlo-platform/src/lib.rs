//! OS-specific services behind `cfg`: paths, keyring, system proxy, autostart, single instance.
//!
//! Implementations arrive with issues #571 (Windows), #572 (Linux) and #573 (macOS).
//! Anything that changes system networking is reached only through `bydlo-runtime`'s safety policy.
