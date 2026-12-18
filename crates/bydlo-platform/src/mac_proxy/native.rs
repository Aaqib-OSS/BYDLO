//! SystemConfiguration has no safe bindings in the workspace. Keep ownership
//! and locking here. No pointer crosses a thread or escapes the transaction.
#![allow(unsafe_code)]
use super::{Protocol, Settings, Store, validate};
use core_foundation::{
    base::{CFType, CFTypeRef, TCFType},
    dictionary::{CFDictionary, CFDictionaryRef, CFMutableDictionary},
    number::CFNumber,
    string::{CFString, CFStringRef},
};
use std::{io, ptr::null};

type Dict = CFDictionary<CFString, CFType>;
type Mutable = CFMutableDictionary<CFString, CFType>;

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCopyValue(store: CFTypeRef, key: CFStringRef) -> CFTypeRef;
    fn SCPreferencesCreate(allocator: CFTypeRef, name: CFStringRef, id: CFStringRef) -> CFTypeRef;
    fn SCPreferencesLock(prefs: CFTypeRef, wait: u8) -> u8;
    fn SCPreferencesUnlock(prefs: CFTypeRef) -> u8;
    fn SCPreferencesPathGetValue(prefs: CFTypeRef, path: CFStringRef) -> CFDictionaryRef;
    fn SCPreferencesPathSetValue(prefs: CFTypeRef, path: CFStringRef, value: CFDictionaryRef)
    -> u8;
    fn SCPreferencesCommitChanges(prefs: CFTypeRef) -> u8;
    fn SCPreferencesApplyChanges(prefs: CFTypeRef) -> u8;
}

struct Locked(CFType);
impl Drop for Locked {
    fn drop(&mut self) {
        // SAFETY: constructed only after successful lock, before releasing the reference.
        unsafe {
            SCPreferencesUnlock(self.0.as_CFTypeRef());
        }
    }
}

impl Locked {
    fn open() -> io::Result<Self> {
        let name = CFString::new("org.bydlo.helper");
        // SAFETY: default allocator and default preferences, name lives through Create.
        let raw = unsafe { SCPreferencesCreate(null(), name.as_concrete_TypeRef(), null()) };
        if raw.is_null() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // SAFETY: Create returns one retained reference. Never block the helper on a lock.
        let prefs = unsafe { CFType::wrap_under_create_rule(raw) };
        if unsafe { SCPreferencesLock(raw, 0) } == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(Self(prefs))
    }

    fn proxies(&self, service: &str) -> io::Result<(CFString, Dict)> {
        validate(service)?;
        let path = CFString::new(&format!("/NetworkServices/{service}/Proxies"));
        // SAFETY: live locked preferences and path. Get returns a borrowed dictionary
        // of property list values; retain it before changing the preferences.
        let raw =
            unsafe { SCPreferencesPathGetValue(self.0.as_CFTypeRef(), path.as_concrete_TypeRef()) };
        if raw.is_null() {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok((path, unsafe { Dict::wrap_under_get_rule(raw) }))
    }

    fn apply(&self) -> io::Result<()> {
        // SAFETY: live locked preferences. Commit and Apply are distinct operations.
        if unsafe { SCPreferencesApplyChanges(self.0.as_CFTypeRef()) } == 0 {
            return Err(io::Error::other("cannot apply proxy settings"));
        }
        Ok(())
    }

    fn commit(&self, path: &CFString, values: &Mutable) -> io::Result<()> {
        let prefs = self.0.as_CFTypeRef();
        // SAFETY: all references remain alive through SetValue and Commit.
        unsafe {
            if SCPreferencesPathSetValue(
                prefs,
                path.as_concrete_TypeRef(),
                values.as_concrete_TypeRef(),
            ) == 0
                || SCPreferencesCommitChanges(prefs) == 0
            {
                return Err(io::Error::other("cannot commit proxy settings"));
            }
        }
        self.apply()
    }
}

fn number(dict: &Dict, key: &str) -> io::Result<Option<u16>> {
    dict.find(CFString::new(key))
        .map(|v| {
            v.downcast::<CFNumber>()
                .and_then(|n| n.to_i64())
                .and_then(|n| u16::try_from(n).ok())
                .ok_or_else(|| io::ErrorKind::InvalidData.into())
        })
        .transpose()
}

fn keys(protocol: Protocol) -> [&'static str; 3] {
    match protocol {
        Protocol::Http => ["HTTPEnable", "HTTPProxy", "HTTPPort"],
        Protocol::Https => ["HTTPSEnable", "HTTPSProxy", "HTTPSPort"],
    }
}

fn settings(dict: &Dict, protocol: Protocol) -> io::Result<Settings> {
    let [enabled, host, port] = keys(protocol);
    let host = dict
        .find(CFString::new(host))
        .map(|v| {
            v.downcast::<CFString>()
                .map(|s| s.to_string())
                .ok_or(io::ErrorKind::InvalidData)
        })
        .transpose()?;
    Ok(Settings {
        enabled: number(dict, enabled)?,
        host,
        port: number(dict, port)?,
    })
}

fn update(dict: &Dict, protocol: Protocol, desired: &Settings) -> Mutable {
    let mut copy = Mutable::from(dict);
    let num = |n: u16| CFNumber::from(i32::from(n)).as_CFType();
    let values = [
        desired.enabled.map(num),
        desired
            .host
            .as_deref()
            .map(|s| CFString::new(s).as_CFType()),
        desired.port.map(num),
    ];
    for (key, value) in keys(protocol).into_iter().zip(values) {
        let key = CFString::new(key);
        if let Some(value) = value {
            copy.set(key, value);
        } else {
            copy.remove(key);
        }
    }
    copy
}

fn ensure_manual(dict: &Dict) -> io::Result<()> {
    for key in [
        "ProxyAutoConfigEnable",
        "ProxyAutoDiscoveryEnable",
        "HTTPRequiresPassword",
        "HTTPSRequiresPassword",
    ] {
        if number(dict, key)?.unwrap_or_default() != 0 {
            return Err(io::ErrorKind::Unsupported.into());
        }
    }
    Ok(())
}

#[derive(Debug)]
pub struct System;
impl Store for System {
    fn primary(&self) -> io::Result<String> {
        for family in ["IPv4", "IPv6"] {
            let key = CFString::new(&format!("State:/Network/Global/{family}"));
            // SAFETY: null requests a temporary session. Copy returns an owned
            // property list. Check its runtime type before dictionary access.
            let raw = unsafe { SCDynamicStoreCopyValue(null(), key.as_concrete_TypeRef()) };
            if raw.is_null() {
                continue;
            }
            let value = unsafe { CFType::wrap_under_create_rule(raw) };
            if value.type_of() != Dict::type_id() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let dict = unsafe { Dict::wrap_under_get_rule(raw.cast()) };
            if let Some(id) = dict
                .find(CFString::new("PrimaryService"))
                .and_then(|v| v.downcast::<CFString>())
            {
                return Ok(id.to_string());
            }
        }
        Err(io::ErrorKind::NotFound.into())
    }

    fn read(&self, service: &str, protocol: Protocol) -> io::Result<Settings> {
        let (_, dict) = Locked::open()?.proxies(service)?;
        ensure_manual(&dict)?;
        settings(&dict, protocol)
    }

    fn replace(
        &mut self,
        service: &str,
        protocol: Protocol,
        expected: &Settings,
        desired: &Settings,
    ) -> io::Result<bool> {
        let prefs = Locked::open()?;
        let (path, dict) = prefs.proxies(service)?;
        let current = settings(&dict, protocol)?;
        if current != *expected {
            if current == *desired {
                // A previous restore may have committed but failed to notify configd.
                prefs.apply()?;
            }
            return Ok(false);
        }
        // A PAC or authentication change between capture and commit must
        // block activation. Rollback must still work after such an edit.
        if desired.is_local() && !expected.is_local() {
            ensure_manual(&dict)?;
        }
        prefs.commit(&path, &update(&dict, protocol, desired))?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn automatic_or_authenticated_settings_are_left_alone() {
        for key in [
            "ProxyAutoConfigEnable",
            "ProxyAutoDiscoveryEnable",
            "HTTPRequiresPassword",
            "HTTPSRequiresPassword",
        ] {
            let mut dict = Mutable::new();
            dict.set(CFString::new(key), CFNumber::from(1).as_CFType());
            assert!(ensure_manual(&dict.to_immutable()).is_err());
        }
    }
    #[test]
    fn in_memory_preferences_keep_unrelated_keys_and_remove_absent_fields() {
        let mut original = Mutable::new();
        original.set(CFString::new("SOCKSEnable"), CFNumber::from(1).as_CFType());
        let original = original.to_immutable();
        let before = settings(&original, Protocol::Http).unwrap();
        let target = Settings::local(std::num::NonZeroU16::MIN);
        let applied = update(&original, Protocol::Http, &target).to_immutable();
        assert!(settings(&applied, Protocol::Http).unwrap() == target);
        let restored = update(&applied, Protocol::Http, &before).to_immutable();
        assert_eq!(restored.len(), 1);
        assert_eq!(number(&restored, "SOCKSEnable").unwrap(), Some(1));
    }
}
