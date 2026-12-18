//! macOS system proxy. Only the privileged helper opens SystemConfiguration.
//! Each protocol has its own journal entry so a later edit to HTTP cannot
//! prevent the HTTPS rollback (or the reverse).
use serde::{Deserialize, Serialize};
use std::{io, num::NonZeroU16};

#[cfg(target_os = "macos")]
mod native;
#[cfg(target_os = "macos")]
pub use native::System;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Protocol {
    Http,
    Https,
}

#[derive(Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(missing_debug_implementations)]
pub struct Settings {
    #[serde(default)]
    pub missing_dictionary: bool,
    pub enabled: Option<u16>,
    pub host: Option<String>,
    pub port: Option<u16>,
}

impl Settings {
    fn local(port: NonZeroU16) -> Self {
        Self {
            missing_dictionary: false,
            enabled: Some(1),
            host: Some("127.0.0.1".into()),
            port: Some(port.get()),
        }
    }
    fn is_local(&self) -> bool {
        self.enabled == Some(1)
            && self.host.as_deref() == Some("127.0.0.1")
            && self.port.is_some_and(|p| p > 0)
    }
    fn valid(&self) -> bool {
        if self.missing_dictionary {
            return self.enabled.is_none() && self.host.is_none() && self.port.is_none();
        }
        self.enabled.unwrap_or_default() <= 1
            && self.host.as_ref().is_none_or(|s| {
                s.len() <= 1024
                    && !s
                        .chars()
                        .any(|c| c.is_control() || matches!(c, '@' | '/' | '?' | '#'))
            })
    }
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(missing_debug_implementations)]
pub struct Snapshot {
    service: String,
    protocol: Protocol,
    settings: Settings,
}

fn validate(service: &str) -> io::Result<()> {
    if service.is_empty()
        || service.len() > 128
        || !service
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

pub trait Store {
    fn primary(&self) -> io::Result<String>;
    fn read(&self, service: &str, protocol: Protocol) -> io::Result<Settings>;
    /// Compare and change only this protocol while holding the preferences lock.
    fn replace(
        &mut self,
        service: &str,
        protocol: Protocol,
        expected: &Settings,
        desired: &Settings,
    ) -> io::Result<bool>;
}

impl Snapshot {
    pub fn targets(store: &impl Store, port: NonZeroU16) -> io::Result<Vec<Self>> {
        let service = store.primary()?;
        validate(&service)?;
        Ok([Protocol::Http, Protocol::Https]
            .map(|protocol| Self {
                service: service.clone(),
                protocol,
                settings: Settings::local(port),
            })
            .into())
    }
    pub fn capture(&self, store: &impl Store) -> io::Result<Self> {
        validate(&self.service)?;
        let settings = store.read(&self.service, self.protocol)?;
        if !settings.valid() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Self {
            settings,
            ..self.clone()
        })
    }
    pub fn replace(&self, store: &mut impl Store, desired: &Self) -> io::Result<bool> {
        validate(&self.service)?;
        if self.service != desired.service
            || self.protocol != desired.protocol
            || !(self.settings.is_local() || desired.settings.is_local())
            || !self.settings.valid()
            || !desired.settings.valid()
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        store.replace(
            &self.service,
            self.protocol,
            &self.settings,
            &desired.settings,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_paths_and_credentials() {
        for name in ["", "../foo", "a/b", "foo\n"] {
            assert!(validate(name).is_err());
        }
        assert!(
            !Settings {
                host: Some("user:secret@host".into()),
                ..Settings::default()
            }
            .valid()
        );
    }
}
