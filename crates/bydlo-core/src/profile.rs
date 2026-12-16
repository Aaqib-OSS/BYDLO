//! Public profile data and the separate credentials produced during import.
use std::num::NonZeroU16;
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub name: Option<String>,
    pub host: String,
    pub port: NonZeroU16,
    pub protocol: Protocol,
    pub transport: Option<String>,
    pub security: Option<String>,
    pub server_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Protocol {
    Socks,
    Http,
    Vless,
    Vmess {
        alter_id: u32,
        cipher: Option<String>,
    },
    Trojan,
    Shadowsocks {
        method: String,
    },
    Hysteria2,
    Tuic,
    /// Device-mode tunnel. Host and port name the first remote; the rest is in the credentials.
    OpenVpn,
    AmneziaWg,
}

impl Protocol {
    /// These profiles always use the helper, regardless of the desktop proxy settings.
    pub fn requires_device_mode(&self) -> bool {
        matches!(self, Self::OpenVpn | Self::AmneziaWg)
    }
}

/// Only explicit access can reveal a value.
/// ```compile_fail
/// use bydlo_core::profile::Secret;
/// println!("{:?}", Secret::new("value"));
/// ```
/// ```compile_fail
/// use bydlo_core::profile::Secret;
/// println!("{}", Secret::new("value"));
/// ```
#[allow(missing_debug_implementations)] // ADR-0005
#[derive(PartialEq, Eq)]
pub struct Secret<T>(T);

impl<T> Secret<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }
    pub fn expose(&self) -> &T {
        &self.0
    }
}

#[allow(missing_debug_implementations)] // ADR-0005
#[derive(PartialEq, Eq)]
pub enum Credentials {
    Anonymous,
    Login {
        username: Secret<String>,
        password: Secret<String>,
    },
    Uuid(Secret<Uuid>),
    Password(Secret<String>),
    Tuic {
        uuid: Secret<Uuid>,
        password: Secret<String>,
    },
    /// Canonical configuration from [`crate::openvpn::Config::render`], keys and login included.
    OpenVpn(Secret<String>),
    /// Canonical `.conf` including private and preshared keys.
    AmneziaWg(Secret<String>),
}

#[allow(missing_debug_implementations)] // ADR-0005
#[derive(PartialEq, Eq)]
pub struct ImportedProfile {
    pub profile: Profile,
    pub credentials: Credentials,
    /// Unclassified parameters can contain keys, tokens, or plugin passwords.
    pub options: Secret<Vec<(String, String)>>,
}
