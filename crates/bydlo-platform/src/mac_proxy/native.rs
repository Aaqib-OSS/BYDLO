//! SystemConfiguration has no safe bindings in the workspace. Keep ownership
//! and locking here. No pointer crosses a thread or escapes the transaction.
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

// SystemConfiguration declarations follow the SDK's Core Foundation ownership rules.
#[allow(unsafe_code)]
#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCopyValue(store: CFTypeRef, key: CFStringRef) -> CFTypeRef;
    fn SCPreferencesCreate(allocator: CFTypeRef, name: CFStringRef, id: CFStringRef) -> CFTypeRef;
    fn SCPreferencesLock(prefs: CFTypeRef, wait: u8) -> u8;
    fn SCPreferencesUnlock(prefs: CFTypeRef) -> u8;
    fn SCPreferencesPathGetValue(prefs: CFTypeRef, path: CFStringRef) -> CFDictionaryRef;
    fn SCPreferencesPathSetValue(prefs: CFTypeRef, path: CFStringRef, value: CFDictionaryRef)
    -> u8;
    fn SCPreferencesPathRemoveValue(prefs: CFTypeRef, path: CFStringRef) -> u8;
    fn SCPreferencesCommitChanges(prefs: CFTypeRef) -> u8;
    fn SCPreferencesApplyChanges(prefs: CFTypeRef) -> u8;
}

struct Locked(CFType);
impl Drop for Locked {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: constructed only after successful lock, before releasing the reference.
        unsafe {
            SCPreferencesUnlock(self.0.as_CFTypeRef());
        }
    }
}

impl Locked {
    #[allow(unsafe_code)]
    fn open() -> io::Result<Self> {
        let name = CFString::new("org.bydlo.helper");
        // SAFETY: default allocator and default preferences, name lives through Create.
        let raw = unsafe { SCPreferencesCreate(null(), name.as_concrete_TypeRef(), null()) };
        if raw.is_null() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // SAFETY: Create returns one retained reference. Never block the helper on a lock.
        let prefs = unsafe { CFType::wrap_under_create_rule(raw) };
        // SAFETY: prefs owns the newly created preferences session during Lock.
        if unsafe { SCPreferencesLock(raw, 0) } == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(Self(prefs))
    }

    #[allow(unsafe_code)]
    fn proxies(&self, service: &str) -> io::Result<(CFString, Option<Dict>)> {
        validate(service)?;
        let base = format!("/NetworkServices/{service}");
        let path = CFString::new(&base);
        // SAFETY: the session is locked and the path lives through the call.
        let raw =
            unsafe { SCPreferencesPathGetValue(self.0.as_CFTypeRef(), path.as_concrete_TypeRef()) };
        if raw.is_null() {
            return Err(io::ErrorKind::NotFound.into());
        }
        // SAFETY: Get returns a borrowed property list retained by the live session.
        // Wrap it as an untyped object until its runtime type has been checked.
        let value = unsafe { CFType::wrap_under_get_rule(raw.cast()) };
        Ok((
            CFString::new(&format!("{base}/Proxies")),
            proxy_dictionary(&value)?,
        ))
    }

    #[allow(unsafe_code)]
    fn apply(&self) -> io::Result<()> {
        // SAFETY: live locked preferences. Commit and Apply are distinct operations.
        if unsafe { SCPreferencesApplyChanges(self.0.as_CFTypeRef()) } == 0 {
            return Err(io::Error::other("cannot apply proxy settings"));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn commit(&self, path: &CFString, values: &Mutable, remove: bool) -> io::Result<()> {
        let prefs = self.0.as_CFTypeRef();
        // SAFETY: all references remain alive through SetValue and Commit.
        unsafe {
            let changed = if remove && values.is_empty() {
                SCPreferencesPathRemoveValue(prefs, path.as_concrete_TypeRef())
            } else {
                SCPreferencesPathSetValue(
                    prefs,
                    path.as_concrete_TypeRef(),
                    values.as_concrete_TypeRef(),
                )
            };
            if changed == 0 || SCPreferencesCommitChanges(prefs) == 0 {
                return Err(io::Error::other("cannot commit proxy settings"));
            }
        }
        self.apply()
    }
}

#[allow(unsafe_code)]
fn dictionary(value: &CFType) -> io::Result<Dict> {
    if value.type_of() != Dict::type_id() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: the live property list is a dictionary with string keys and
    // CF property list values. Get retains it for the lifetime of the wrapper.
    Ok(unsafe { Dict::wrap_under_get_rule(value.as_CFTypeRef().cast()) })
}

fn proxy_dictionary(service: &CFType) -> io::Result<Option<Dict>> {
    dictionary(service)?
        .find(CFString::new("Proxies"))
        .map(|v| dictionary(&v))
        .transpose()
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

fn settings(dict: Option<&Dict>, protocol: Protocol) -> io::Result<Settings> {
    let Some(dict) = dict else {
        return Ok(Settings {
            missing_dictionary: true,
            ..Settings::default()
        });
    };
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
        missing_dictionary: false,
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
    #[allow(unsafe_code)]
    fn primary(&self) -> io::Result<String> {
        for family in ["IPv4", "IPv6"] {
            let key = CFString::new(&format!("State:/Network/Global/{family}"));
            // SAFETY: null requests a temporary session. Copy returns an owned
            // property list. Check its runtime type before dictionary access.
            let raw = unsafe { SCDynamicStoreCopyValue(null(), key.as_concrete_TypeRef()) };
            if raw.is_null() {
                continue;
            }
            // SAFETY: Copy returned a non-null owned property list.
            let value = unsafe { CFType::wrap_under_create_rule(raw) };
            let dict = dictionary(&value)?;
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
        if let Some(dict) = &dict {
            ensure_manual(dict)?;
        }
        settings(dict.as_ref(), protocol)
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
        let current = settings(dict.as_ref(), protocol)?;
        if current != *expected {
            if current == *desired {
                // A previous restore may have committed but failed to notify configd.
                prefs.apply()?;
            }
            return Ok(false);
        }
        let dict = dict.unwrap_or_else(|| Mutable::new().to_immutable());
        // A PAC or authentication change between capture and commit must
        // block activation. Rollback must still work after such an edit.
        if desired.is_local() && !expected.is_local() {
            ensure_manual(&dict)?;
        }
        prefs.commit(
            &path,
            &update(&dict, protocol, desired),
            desired.missing_dictionary,
        )?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_and_malformed_proxy_dictionaries_are_distinct() {
        let mut service = Mutable::new();
        let missing = proxy_dictionary(&service.as_CFType()).unwrap();
        assert!(
            settings(missing.as_ref(), Protocol::Http)
                .unwrap()
                .missing_dictionary
        );
        service.set(
            CFString::new("Proxies"),
            CFString::new("wrong type").as_CFType(),
        );
        assert!(proxy_dictionary(&service.as_CFType()).is_err());
        assert!(proxy_dictionary(&CFNumber::from(1).as_CFType()).is_err());
    }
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
        let before = settings(Some(&original), Protocol::Http).unwrap();
        let target = Settings::local(std::num::NonZeroU16::MIN);
        let applied = update(&original, Protocol::Http, &target).to_immutable();
        assert!(settings(Some(&applied), Protocol::Http).unwrap() == target);
        let restored = update(&applied, Protocol::Http, &before).to_immutable();
        assert_eq!(restored.len(), 1);
        assert_eq!(number(&restored, "SOCKSEnable").unwrap(), Some(1));
    }
}

// The session owns this key. configd removes it on disconnect (also on a crash)
// unless another session has replaced it. Never overwrite service preferences.
#[allow(unsafe_code)]
#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCreate(
        allocator: CFTypeRef,
        name: CFStringRef,
        callback: CFTypeRef,
        context: CFTypeRef,
    ) -> CFTypeRef;
    fn SCDynamicStoreAddTemporaryValue(store: CFTypeRef, key: CFStringRef, value: CFTypeRef) -> u8;
}

impl System {
    /// Keep the returned session on the calling thread until disconnect.
    #[allow(unsafe_code)]
    pub fn tunnel_dns(id: u64, servers: &[std::net::IpAddr]) -> io::Result<impl Drop + use<>> {
        use core_foundation::array::CFArray;
        if servers.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let addresses: Vec<_> = servers
            .iter()
            .map(|ip| CFString::new(&ip.to_string()))
            .collect();
        let values = Dict::from_CFType_pairs(&[
            (
                CFString::new("ServerAddresses"),
                CFArray::from_CFTypes(&addresses).as_CFType(),
            ),
            (
                CFString::new("SupplementalMatchDomains"),
                CFArray::from_CFTypes(&[CFString::new("")]).as_CFType(),
            ),
            (
                CFString::new("SearchOrder"),
                CFNumber::from(1i32).as_CFType(),
            ),
        ]);
        let name = CFString::new("org.bydlo.helper");
        let key = CFString::new(&format!("State:/Network/Service/BYDLO-{id:016x}/DNS"));
        // SAFETY: no callbacks, default allocator, live name. Create transfers ownership.
        let raw =
            unsafe { SCDynamicStoreCreate(null(), name.as_concrete_TypeRef(), null(), null()) };
        if raw.is_null() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        // SAFETY: non-null retained store, released once by CFType.
        let store = unsafe { CFType::wrap_under_create_rule(raw) };
        // SAFETY: store, key and property list remain live for the entire call.
        if unsafe {
            SCDynamicStoreAddTemporaryValue(raw, key.as_concrete_TypeRef(), values.as_CFTypeRef())
        } == 0
        {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(store)
    }
}
