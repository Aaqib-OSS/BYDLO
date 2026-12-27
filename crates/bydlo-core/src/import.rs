//! Pure text import. Errors never include the input or underlying decoder messages.
use crate::profile::{Credentials, ImportedProfile, Profile, Protocol, Secret, UserId};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use percent_encoding::percent_decode_str;
use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, Visitor};
use serde_json::{Map, Value};
use std::num::NonZeroU16;
use thiserror::Error;
use url::{Host, Url};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ImportError {
    #[error("expected a PNG or JPEG with one readable QR code")]
    Qr,
    #[error("empty input")]
    Empty,
    #[error("unsupported scheme")]
    UnknownScheme,
    #[error("unsupported protocol: {0}")]
    Deferred(&'static str),
    #[error("certificate verification disabled")]
    Insecure,
    #[error("invalid base64")]
    Base64,
    #[error("invalid UTF-8")]
    Encoding,
    #[error("unsupported link options")]
    UnsupportedOptions,
    #[error("invalid link")]
    Link,
    #[error("invalid host or port")]
    Endpoint,
    #[error("invalid credentials")]
    Credentials,
    #[error("invalid VMess JSON")]
    Json,
    #[error("line {number}: {source}")]
    Line {
        number: usize,
        source: Box<ImportError>,
    },
}
use ImportError as E;
type Result<T> = std::result::Result<T, E>;

fn base64(s: &str) -> Result<String> {
    if s.is_empty() {
        return Err(E::Empty);
    }
    let bytes = [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|engine| engine.decode(s).ok())
        .ok_or(E::Base64)?;
    String::from_utf8(bytes).map_err(|_| E::Encoding)
}

pub(crate) fn decode(s: &str) -> Result<String> {
    if s.split('%').skip(1).any(|part| {
        !part
            .get(..2)
            .is_some_and(|p| p.bytes().all(|c| c.is_ascii_hexdigit()))
    }) {
        return Err(E::Encoding);
    }
    let value = percent_decode_str(s)
        .decode_utf8()
        .map_err(|_| E::Encoding)?;
    if value.chars().any(char::is_control) {
        return Err(E::Encoding);
    }
    Ok(value.into_owned())
}

/// The name after `#` in a link. It has no effect on the connection, so a stray `%` stays as
/// written.
pub fn label(s: &str) -> String {
    percent_decode_str(s)
        .decode_utf8()
        .unwrap_or(s.into())
        .chars()
        .filter(|c| !c.is_control())
        .collect()
}

fn uuid(s: &str) -> Result<Secret<UserId>> {
    s.parse().map(Secret::new).map_err(|_| E::Credentials)
}
fn password(s: &str) -> Result<Secret<String>> {
    if s.is_empty() {
        return Err(E::Credentials);
    }
    Ok(Secret::new(s.to_owned()))
}
pub(crate) fn host(s: &str) -> Result<String> {
    if s.is_empty() || s.contains(['@', '/', '?', '#', '\\']) || s.chars().any(char::is_whitespace)
    {
        return Err(E::Endpoint);
    }
    if let Ok(ip) = s.parse::<std::net::Ipv6Addr>() {
        return Ok(ip.to_string());
    }
    match Host::parse(s).map_err(|_| E::Endpoint)? {
        Host::Ipv6(ip) => Ok(ip.to_string()),
        other => Ok(other.to_string()),
    }
}

/// The object of a VMess link. `Value` keeps only the last of repeated keys, so a second
/// `tls` or `add` could silently change the connection. Here a repeated key is an error.
struct VmessFields(Map<String, Value>);

impl<'de> Deserialize<'de> for VmessFields {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Fields;
        impl<'de> Visitor<'de> for Fields {
            type Value = VmessFields;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<VmessFields, A::Error> {
                let mut fields = Map::new();
                while let Some((key, value)) = map.next_entry::<String, Value>()? {
                    if fields.insert(key, value).is_some() {
                        return Err(A::Error::custom("repeated key"));
                    }
                }
                Ok(VmessFields(fields))
            }
        }
        deserializer.deserialize_map(Fields)
    }
}

fn vmess(body: &str) -> Result<ImportedProfile> {
    let VmessFields(fields) = serde_json::from_str(&base64(body)?).map_err(|_| E::Json)?;
    let string = |key: &str| {
        fields
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    };
    // A value of another type is an error: without `tls` or `net` the profile would silently
    // describe another connection.
    let option = |key: &str| match fields.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone()).filter(|t| !t.is_empty())),
        Some(_) => Err(E::Json),
    };
    let number = |key: &str| {
        fields
            .get(key)
            .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
    };
    let port = number("port")
        .and_then(|n| u16::try_from(n).ok())
        .and_then(NonZeroU16::new)
        .ok_or(E::Endpoint)?;
    let alter_id = match fields.get("aid") {
        None => 0,
        Some(Value::String(text)) if text.is_empty() => 0,
        Some(_) => number("aid")
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(E::Json)?,
    };
    let profile = Profile {
        name: string("ps").map(str::to_owned),
        host: host(string("add").ok_or(E::Endpoint)?)?,
        port,
        protocol: Protocol::Vmess {
            alter_id,
            cipher: option("scy")?,
        },
        transport: option("net")?,
        security: option("tls")?,
        server_name: option("sni")?,
    };
    let credentials = Credentials::Uuid(uuid(string("id").ok_or(E::Credentials)?)?);
    let options = fields
        .iter()
        .filter(|(k, _)| {
            !matches!(
                k.as_str(),
                "id" | "add" | "port" | "aid" | "ps" | "scy" | "net" | "tls" | "sni" | "v"
            )
        })
        .map(|(k, v)| {
            (
                k.clone(),
                v.as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| v.to_string()),
            )
        })
        .collect();
    Ok(ImportedProfile {
        profile,
        credentials,
        options: Secret::new(options),
    })
}

fn auth(scheme: &str, raw: &str, legacy: bool) -> Result<(Protocol, Credentials)> {
    match scheme {
        "socks" | "http" | "https" => {
            let protocol = if scheme == "socks" {
                Protocol::Socks
            } else {
                Protocol::Http
            };
            let credentials = if raw.is_empty() {
                Credentials::Anonymous
            } else {
                let (username, pw) = match raw.split_once(':') {
                    Some((username, pw)) => (decode(username)?, decode(pw)?),
                    // v2rayN writes `user:password` of SOCKS in base64.
                    None if scheme == "socks" => {
                        let login = base64(&decode(raw)?)?;
                        let (username, pw) = login.split_once(':').ok_or(E::Credentials)?;
                        (username.to_owned(), pw.to_owned())
                    }
                    None => return Err(E::Credentials),
                };
                Credentials::Login {
                    username: password(&username)?,
                    password: password(&pw)?,
                }
            };
            Ok((protocol, credentials))
        }
        "vless" => Ok((Protocol::Vless, Credentials::Uuid(uuid(&decode(raw)?)?))),
        "trojan" => Ok((
            Protocol::Trojan,
            Credentials::Password(password(&decode(raw)?)?),
        )),
        "hy2" | "hysteria2" => Ok((
            Protocol::Hysteria2,
            Credentials::Password(password(&decode(raw)?)?),
        )),
        "tuic" => {
            let (id, pw) = raw.split_once(':').ok_or(E::Credentials)?;
            Ok((
                Protocol::Tuic,
                Credentials::Tuic {
                    uuid: uuid(&decode(id)?)?,
                    password: password(&decode(pw)?)?,
                },
            ))
        }
        "ss" => {
            let user = if legacy {
                raw.to_owned()
            } else {
                let decoded = decode(raw)?;
                if decoded.contains(':') {
                    decoded
                } else {
                    base64(&decoded)?
                }
            };
            let (method, pw) = user.split_once(':').ok_or(E::Credentials)?;
            if !matches!(
                method,
                "none"
                    | "plain"
                    | "aes-128-gcm"
                    | "aes-192-gcm"
                    | "aes-256-gcm"
                    | "chacha20-ietf-poly1305"
                    | "xchacha20-ietf-poly1305"
                    | "chacha20-poly1305"
                    | "2022-blake3-aes-128-gcm"
                    | "2022-blake3-aes-256-gcm"
                    | "2022-blake3-chacha20-poly1305"
                    | "aes-128-ctr"
                    | "aes-192-ctr"
                    | "aes-256-ctr"
                    | "aes-128-cfb"
                    | "aes-192-cfb"
                    | "aes-256-cfb"
                    | "rc4-md5"
                    | "chacha20-ietf"
                    | "xchacha20"
                    | "chacha20"
            ) {
                return Err(E::Credentials);
            }
            Ok((
                Protocol::Shadowsocks {
                    method: method.to_owned(),
                },
                Credentials::Password(password(pw)?),
            ))
        }
        _ => Err(E::UnknownScheme),
    }
}

fn without_bom(text: &str) -> &str {
    text.strip_prefix('\u{feff}').unwrap_or(text)
}

/// Parse a single share link without fetching anything.
pub fn parse_link(input: &str) -> Result<ImportedProfile> {
    let input = without_bom(input).trim();
    if input.is_empty() {
        return Err(E::Empty);
    }
    if input.chars().any(char::is_control) {
        return Err(E::Link);
    }
    let (scheme, body) = input.split_once("://").ok_or(E::Link)?;
    let mut scheme = scheme.to_ascii_lowercase();
    if scheme == "socks5" {
        scheme = "socks".into();
    }
    let (body, name) = body
        .split_once('#')
        .map_or((body, None), |(b, n)| (b, Some(n)));
    match scheme.as_str() {
        "wireguard" => {
            let name = name.map(label).filter(|s| !s.trim().is_empty());
            return crate::tunnel_import::wireguard_link(input)
                .and_then(|wg| wg.into_profile(name))
                .map_err(|_| E::Link);
        }
        "vmess" => {
            let mut result = vmess(body)?;
            if let Some(name) = name {
                result.profile.name = Some(label(name))
            }
            return Ok(result);
        }
        "socks" | "http" | "https" | "ss" | "vless" | "trojan" | "tuic" | "hysteria2" | "hy2" => {}
        "anytls" => return Err(E::Deferred("AnyTLS")),
        "shadowtls" => return Err(E::Deferred("ShadowTLS")),
        "ssh" => return Err(E::Deferred("SSH")),
        "naive+https" | "naive" => return Err(E::Deferred("NaiveProxy")),
        _ => return Err(E::UnknownScheme),
    }
    let (authority, query) = body.split_once('?').unwrap_or((body, ""));
    let legacy = scheme == "ss" && !authority.contains('@');
    let expanded;
    let authority = if legacy {
        expanded = base64(authority)?;
        expanded.as_str()
    } else {
        authority
    };
    let (user, server) = match authority.rsplit_once('@') {
        Some(("", _)) => return Err(E::Credentials),
        Some(parts) => parts,
        None if matches!(scheme.as_str(), "socks" | "http" | "https") => ("", authority),
        None => return Err(E::Credentials),
    };
    let (protocol, credentials) = auth(&scheme, user, legacy)?;
    if server.chars().any(char::is_whitespace)
        || server.trim_end_matches('/').contains('/')
        || server.ends_with("//")
    {
        return Err(E::Endpoint);
    }
    let url = Url::parse(&format!("profile://{server}")).map_err(|_| E::Endpoint)?;
    let port = match url.port() {
        // The port is optional in the Hysteria 2 link format.
        None if protocol == Protocol::Hysteria2 => Some(443),
        port => port,
    };
    let port = port.and_then(NonZeroU16::new).ok_or(E::Endpoint)?;
    let mut profile = Profile {
        name: name.map(label),
        host: host(url.host_str().ok_or(E::Endpoint)?)?,
        port,
        protocol,
        transport: None,
        security: (scheme == "https").then(|| "tls".into()),
        server_name: None,
    };
    let mut options = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode(k)?;
        if !seen.insert(key.clone()) {
            return Err(E::Link);
        }
        let value = decode(v)?;
        match key.as_str() {
            "fp" if !matches!(
                value.as_str(),
                "" | "chrome"
                    | "firefox"
                    | "safari"
                    | "ios"
                    | "android"
                    | "edge"
                    | "360"
                    | "qq"
                    | "random"
                    | "randomized"
                    | "randomizedalpn"
                    | "randomizednoalpn"
                    | "unsafe"
                    | "hellogolang"
            ) =>
            {
                return Err(E::UnsupportedOptions);
            }
            "type" | "security" | "sni" if value.is_empty() => (),
            "type" => profile.transport = Some(value),
            "security" if scheme == "https" && value != "tls" => return Err(E::Link),
            "security" => profile.security = Some(value),
            "sni" => profile.server_name = Some(value),
            _ => options.push((key, value)),
        }
    }
    Ok(ImportedProfile {
        profile,
        credentials,
        options: Secret::new(options),
    })
}

/// Only a short display fragment can leave the import pipeline. Never log the label.
#[derive(Clone, PartialEq, Eq)]
pub struct DisplayLabel(String);
impl std::fmt::Debug for DisplayLabel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[label]")
    }
}
impl DisplayLabel {
    pub fn text(&self) -> &str {
        &self.0
    }

    fn parse(line: &str) -> Option<Self> {
        let (body, fragment) = line.trim().split_once('#')?;
        if !body.contains("://") || fragment.len() > 256 {
            return None;
        }
        let name = decode(fragment).ok()?;
        let name = name.trim();
        if name.is_empty()
            || name.chars().count() > 36
            || !name.chars().any(char::is_alphabetic)
            || !name.chars().all(|c| {
                c.is_alphabetic()
                    || c.is_ascii_digit()
                    || matches!(c, ' ' | '(' | ')' | '-' | '🇦'..='🇿')
            })
            || name.split_whitespace().any(|w| w.chars().count() > 16)
            || name.chars().filter(char::is_ascii_digit).count() > 3
        {
            return None;
        }
        let decoded = decode(body).ok()?;
        if decoded.contains(name)
            || decoded
                .split(|c: char| !c.is_alphanumeric())
                .any(|part| part.len() >= 4 && name.contains(part))
        {
            return None;
        }
        Some(Self(name.into()))
    }
}

/// A failed link without its potentially sensitive input.
#[derive(Debug, PartialEq, Eq)]
pub struct SkippedLine {
    /// One-based position in the decoded body, including blank lines.
    pub number: usize,
    pub error: ImportError,
    pub label: Option<DisplayLabel>,
}

/// Successful imports contain at least one profile. Both lists preserve input order.
#[allow(missing_debug_implementations)] // Imported profiles contain secrets.
pub struct Subscription {
    pub profiles: Vec<ImportedProfile>,
    pub skipped: Vec<SkippedLine>,
    /// Clash warnings refer to proxy positions rather than physical lines.
    pub clash_warnings: Vec<crate::config_import::Warning>,
}

/// `#` and `;` never occur in base64. A line of base64 may start with `//`, but it has no
/// spaces or colons.
fn comment(line: &str) -> bool {
    let line = line.trim_start();
    line.starts_with(['#', ';']) || (line.starts_with("//") && line.contains([' ', ':']))
}

/// Import plain or base64 text. Comments, such as `#profile-title: …`, are not entries.
/// If every link fails, report the first failure.
pub fn parse_subscription(input: &str) -> Result<Subscription> {
    let input = without_bom(input);
    let decoded;
    let entries = input.lines().filter(|line| !comment(line));
    let body = if entries.clone().any(|line| line.contains("://")) {
        input
    } else {
        let text: String = entries.flat_map(str::split_whitespace).collect();
        decoded = base64(&text)?;
        without_bom(&decoded)
    };
    let mut profiles = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();
    for (i, line) in body.lines().enumerate() {
        if line.trim().is_empty() || comment(line) {
            continue;
        }
        match parse_link(line) {
            Ok(profile)
                if profile.profile.protocol != Protocol::AmneziaWg
                    && !crate::generate::supports_link(&profile) =>
            {
                skipped.push(SkippedLine {
                    label: DisplayLabel::parse(line),
                    number: i + 1,
                    error: if profile.options.expose().iter().any(|(key, value)| {
                        matches!(
                            key.as_str(),
                            "allowInsecure" | "insecure" | "allow_insecure"
                        ) && !matches!(value.as_str(), "" | "0" | "false")
                    }) {
                        E::Insecure
                    } else {
                        E::UnsupportedOptions
                    },
                })
            }
            Ok(profile) => {
                if profile
                    .options
                    .expose()
                    .iter()
                    .any(|(k, v)| crate::generate::metadata(k, v))
                {
                    warnings.push(crate::config_import::Warning::Options(i + 1));
                }
                profiles.push(profile);
            }
            Err(error) => skipped.push(SkippedLine {
                label: DisplayLabel::parse(line),
                number: i + 1,
                error,
            }),
        }
    }
    if profiles.is_empty() {
        let first = skipped.into_iter().next().ok_or(E::Empty)?;
        return Err(E::Line {
            number: first.number,
            source: Box::new(first.error),
        });
    }
    Ok(Subscription {
        profiles,
        skipped,
        clash_warnings: warnings,
    })
}

/// Detect shared images even when the document provider gives no specific MIME type.
pub fn is_qr_image_format(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x89PNG\r\n\x1a\n") || bytes.starts_with(&[0xff, 0xd8, 0xff])
}

/// Bound both the compressed input and the decoded raster before QR detection.
pub fn parse_qr_image(bytes: &[u8]) -> Result<Subscription> {
    use image::{ImageFormat, ImageReader, Limits};
    if bytes.len() > crate::limits::IMPORT_BYTES {
        return Err(E::Qr);
    }
    let format = image::guess_format(bytes).map_err(|_| E::Qr)?;
    if !matches!(format, ImageFormat::Png | ImageFormat::Jpeg) {
        return Err(E::Qr);
    }
    let mut reader = ImageReader::with_format(std::io::Cursor::new(bytes), format);
    let mut limits = Limits::default();
    limits.max_image_width = Some(crate::limits::QR_DIMENSION);
    limits.max_image_height = Some(crate::limits::QR_DIMENSION);
    limits.max_alloc = Some(crate::limits::QR_ALLOC_BYTES);
    reader.limits(limits);
    let pixels = reader.decode().map_err(|_| E::Qr)?.into_luma8();
    decode_qr(&pixels)
}

/// Clipboard images arrive as uncompressed RGBA pixels.
pub fn parse_qr_rgba(width: usize, height: usize, bytes: &[u8]) -> Result<Subscription> {
    let max = crate::limits::QR_DIMENSION as usize;
    if !(1..=max).contains(&width)
        || !(1..=max).contains(&height)
        || bytes.len() != width * height * 4
        || bytes.len() as u64 > crate::limits::QR_ALLOC_BYTES
    {
        return Err(E::Qr);
    }
    let rgba =
        image::ImageBuffer::<image::Rgba<u8>, _>::from_raw(width as u32, height as u32, bytes)
            .ok_or(E::Qr)?;
    decode_qr(&image::imageops::grayscale(&rgba))
}

fn decode_qr(pixels: &image::GrayImage) -> Result<Subscription> {
    let mut decoder = quircs::Quirc::default();
    let mut codes = decoder.identify(pixels.width() as usize, pixels.height() as usize, pixels);
    let code = codes.next().ok_or(E::Qr)?.map_err(|_| E::Qr)?;
    if codes.next().is_some() {
        return Err(E::Qr);
    }
    let data = code.decode().map_err(|_| E::Qr)?;
    parse_subscription(std::str::from_utf8(&data.payload).map_err(|_| E::Encoding)?)
}
