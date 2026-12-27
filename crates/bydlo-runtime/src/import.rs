//! One import path for text from the clipboard, files, QR images and other apps. Shared by the
//! desktop app and Android.
use crate::{
    profiles::{ProfileError, Profiles},
    storage::Store,
};
use bydlo_core::{
    config_import::{Warning, clash},
    custom,
    import::SkippedLine,
    tunnel_import::{Invalid, WireGuard, wireguard, wireguard_link},
};
pub use bydlo_core::{
    generate::Error as ConfigError,
    import::{
        ImportError, Subscription, is_qr_image_format, parse_qr_image, parse_qr_rgba,
        parse_subscription,
    },
    openvpn,
};
use thiserror::Error;

#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum Error {
    #[error("no supported links or subscription")]
    Links,
    #[error("export a .conf file from AmneziaVPN")]
    AmneziaKey,
    #[error("unsupported profile options")]
    UnsupportedOptions,
    #[error("unsupported protocol {0}")]
    Deferred(&'static str),
    #[error("invalid or unsupported AmneziaWG configuration")]
    AmneziaWg,
    #[error("OpenVPN file refused")]
    OpenVpn(openvpn::Error),
    #[error("own JSON refused: {0}")]
    Custom(#[from] bydlo_core::custom::Refused),
}

#[allow(missing_debug_implementations)] // Holds credentials (ADR-0005).
pub enum Parsed {
    Ready(Subscription),
    /// An OpenVPN file that still needs a login, with its profile name.
    Login(Box<openvpn::Config>, Option<String>),
}

pub fn unsupported_options(error: &ImportError) -> bool {
    matches!(
        error,
        ImportError::UnsupportedOptions | ImportError::Insecure
    ) || matches!(error, ImportError::Line { source, .. } if matches!(**source, ImportError::UnsupportedOptions | ImportError::Insecure))
}

/// Recognize tunnel files before link parsing. `name` is the file name without extension.
pub fn parse_text(text: &str, name: Option<String>) -> Result<Parsed, Error> {
    let config = text.trim_start_matches('\u{feff}');
    let trimmed = config.trim();
    if !trimmed.contains(['\n', '\r'])
        && trimmed
            .split_once("://")
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("vpn"))
    {
        return Err(Error::AmneziaKey);
    }
    if !trimmed.contains(['\n', '\r'])
        && trimmed
            .split_once("://")
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("wireguard"))
    {
        // The name in the link describes the server better than the name of its file.
        let name = trimmed
            .split_once('#')
            .map(|(_, name)| bydlo_core::import::label(name))
            .filter(|label| !label.trim().is_empty())
            .or(name);
        return wireguard_link(trimmed)
            .and_then(|wg| device_profile(wg, name))
            .map(Parsed::Ready)
            .map_err(|_| Error::AmneziaWg);
    }
    if let Some(engine) = custom::detect(config) {
        return Ok(Parsed::Ready(Subscription {
            profiles: vec![custom::profile(engine, config, name)?],
            skipped: Vec::new(),
            clash_warnings: Vec::new(),
        }));
    }
    // Look for a mapping key, not a URL containing "proxies" or a file extension.
    if trimmed.starts_with('{')
        || config.lines().any(|line| {
            let line = line.trim_start().trim_start_matches('{').trim_start();
            line.split_once(':').is_some_and(|(key, _)| {
                matches!(key.trim(), "proxies" | "\"proxies\"" | "'proxies'")
            })
        })
    {
        let list = clash(config).map_err(|_| Error::Links)?;
        return Ok(Parsed::Ready(Subscription {
            profiles: list.profiles,
            skipped: Vec::new(),
            clash_warnings: list.warnings,
        }));
    }
    if config.lines().any(|line| {
        line.split('#')
            .next()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("[Interface]"))
    }) {
        return amneziawg_import(config, name)
            .map(Parsed::Ready)
            .map_err(|_| Error::AmneziaWg);
    }
    if !is_openvpn(config) {
        return parse_subscription(text)
            .map(Parsed::Ready)
            .map_err(|error| {
                if let ImportError::Line { source, .. } = &error
                    && let ImportError::Deferred(protocol) = **source
                {
                    Error::Deferred(protocol)
                } else if unsupported_options(&error) {
                    Error::UnsupportedOptions
                } else {
                    Error::Links
                }
            });
    }
    let config = openvpn::parse(config).map_err(Error::OpenVpn)?;
    if config.needs_credentials() {
        return Ok(Parsed::Login(Box::new(config), name));
    }
    openvpn_import(config, name)
        .map(Parsed::Ready)
        .map_err(Error::OpenVpn)
}

/// Only positions, filtered display fragments and fixed reasons reach the UI.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub invalid: usize,
    pub reasons: Vec<(
        usize,
        &'static str,
        Option<bydlo_core::import::DisplayLabel>,
    )>,
    pub duplicates: usize,
    pub ignored_options: usize,
    pub extra_sections: bool,
}

impl ImportReport {
    /// Without duplicates: only the saved list tells how many there were.
    pub fn of(data: &Subscription) -> Self {
        let mut report = Self {
            invalid: data.skipped.len(),
            reasons: data
                .skipped
                .iter()
                .map(|line| {
                    (
                        line.number,
                        match line.error {
                            ImportError::Deferred(name) => name,
                            ImportError::Insecure => "insecure",
                            ImportError::UnsupportedOptions => "options",
                            ImportError::Credentials => "credentials",
                            ImportError::Endpoint => "endpoint",
                            _ => "invalid",
                        },
                        line.label.clone(),
                    )
                })
                .collect(),
            ..Self::default()
        };
        for warning in &data.clash_warnings {
            match warning {
                Warning::Skipped(_) => report.invalid += 1,
                Warning::Options(_) => report.ignored_options += 1,
                Warning::ExtraSections => report.extra_sections = true,
            }
        }
        report
    }

    /// Whether a subscription lost something. Every Clash file has other sections, and
    /// repeated servers are no loss.
    pub fn incomplete(&self) -> bool {
        self.invalid > 0 || self.ignored_options > 0
    }
}

/// Outcome of [`add`].
#[allow(missing_debug_implementations)]
pub struct Added {
    pub added: usize,
    pub profiles: Profiles,
    /// The profile to select: the first new one, or the active one. None for a report without changes.
    pub index: Option<usize>,
    pub report: ImportReport,
}

/// Add `data` to `profiles`, in memory only without a `store`. `active` keeps the selected
/// profile of a running connection.
pub fn add(
    mut profiles: Profiles,
    store: Option<&Store>,
    data: Subscription,
    active: Option<usize>,
) -> Result<Added, ProfileError> {
    let mut report = ImportReport::of(&data);
    let count = data.profiles.len();
    let result = if let Some(store) = store {
        profiles.import(store, data, active).map(|(saved, index)| {
            profiles = saved;
            index
        })
    } else {
        profiles.append(data)
    };
    let first = match result {
        Err(ProfileError::Duplicate) if report.incomplete() => {
            report.duplicates = count;
            return Ok(Added {
                added: 0,
                profiles,
                index: None,
                report,
            });
        }
        other => other?,
    };
    report.duplicates = count.saturating_sub(profiles.labels().len() - first);
    Ok(Added {
        added: profiles.labels().len() - first,
        report,
        index: Some(active.unwrap_or(first)),
        profiles,
    })
}

/// Several files as one import. A file without a usable profile counts as a skipped entry. If
/// there is no profile at all, the first error is the result, or `empty` without any.
pub fn merge<E>(
    files: impl IntoIterator<Item = Result<Subscription, E>>,
    empty: E,
) -> Result<Subscription, E> {
    let mut all = Subscription {
        profiles: Vec::new(),
        skipped: Vec::new(),
        clash_warnings: Vec::new(),
    };
    let mut first = None;
    for (index, file) in files.into_iter().enumerate() {
        match file {
            Ok(data) => {
                all.profiles.extend(data.profiles);
                all.skipped.extend(data.skipped);
                all.clash_warnings.extend(data.clash_warnings);
            }
            Err(error) => {
                first = first.or(Some(error));
                all.skipped.push(SkippedLine {
                    label: None,
                    number: index + 1,
                    error: ImportError::Link,
                });
            }
        }
    }
    if all.profiles.is_empty() {
        return Err(first.unwrap_or(empty));
    }
    Ok(all)
}

/// Import a device profile without resolving peer names or exposing keys in metadata.
pub fn amneziawg_import(text: &str, name: Option<String>) -> Result<Subscription, Invalid> {
    device_profile(wireguard(text)?, name)
}

fn device_profile(wg: WireGuard, name: Option<String>) -> Result<Subscription, Invalid> {
    Ok(Subscription {
        profiles: vec![wg.into_profile(name)?],
        skipped: Vec::new(),
        clash_warnings: Vec::new(),
    })
}

/// True when the text looks like an OpenVPN file rather than links or a subscription.
fn is_openvpn(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim();
        line == "client" || line == "tls-client" || line.starts_with("remote ")
    })
}

/// One OpenVPN profile as an import batch. The caller attaches a login first if needed.
pub fn openvpn_import(
    config: openvpn::Config,
    name: Option<String>,
) -> Result<Subscription, openvpn::Error> {
    if config.needs_credentials() {
        return Err(openvpn::Error::Missing("login"));
    }
    Ok(Subscription {
        profiles: vec![config.into_profile(name)?],
        skipped: Vec::new(),
        clash_warnings: Vec::new(),
    })
}

#[test]
fn report_shows_only_safe_fragments_and_fixed_reasons() {
    let sub = parse_subscription(concat!(
        "socks://example.net:1080?panelHint=ok#Good\n",
        "trojan://private-key@example.net:443?allowInsecure=1#Berlin%202\n",
        "trojan://private-key@example.net:443?allowInsecure=1#private-key\n",
        "trojan://private-key@example.net:443?allowInsecure=1#vpn.example.org\n",
        "trojan://private-key@example.net:443?allowInsecure=1#https%3A%2F%2Fexample.net%2Fsecret"
    ))
    .unwrap();
    let report = ImportReport::of(&sub);
    assert_eq!(sub.profiles.len(), 1);
    assert_eq!(report.ignored_options, 1);
    assert_eq!(report.reasons.len(), 4);
    assert_eq!(report.reasons[0].2.as_ref().unwrap().text(), "Berlin 2");
    assert!(
        report
            .reasons
            .iter()
            .all(|(_, reason, _)| *reason == "insecure")
    );
    assert!(
        report
            .reasons
            .iter()
            .skip(1)
            .all(|(_, _, name)| name.is_none())
    );
    let log = format!("{report:?}");
    for sensitive in ["example.net", "private-key", "Berlin", "secret", "://"] {
        assert!(!log.contains(sensitive));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicates_keep_skipped_counts() {
        let link = "socks://example.org:1080";
        let saved = add(
            Profiles::default(),
            None,
            parse_subscription(link).unwrap(),
            None,
        )
        .unwrap();
        let data = parse_subscription(&format!("{link}\nbroken")).unwrap();
        let result = add(saved.profiles, None, data, Some(0)).unwrap();
        assert_eq!(
            (
                result.report.invalid,
                result.report.duplicates,
                result.index
            ),
            (1, 1, None)
        );
        assert_eq!(result.profiles.labels().len(), 1);
        assert!(matches!(
            parse_text("vpn://example", None),
            Err(Error::AmneziaKey)
        ));
    }

    #[test]
    fn clash_flow_keys_can_appear_in_either_order() {
        let proxies =
            "proxies: [{type: trojan, name: A, server: a.example, port: 443, password: p}]";
        for input in [
            format!("{{{proxies}, mode: rule}}"),
            format!("{{mode: rule, {proxies}}}"),
            format!("mode: rule\n{proxies}"),
        ] {
            let Parsed::Ready(list) = parse_text(&input, None).unwrap() else {
                panic!()
            };
            assert_eq!(list.profiles.len(), 1);
            assert_eq!(list.profiles[0].profile.host, "a.example");
            assert_eq!(list.clash_warnings, [Warning::ExtraSections]);
        }
        let Parsed::Ready(link) = parse_text("socks://proxies.example:1080#proxies", None).unwrap()
        else {
            panic!()
        };
        assert_eq!(link.profiles[0].profile.host, "proxies.example");
        assert!(parse_text("{nested: {proxies: []}}", None).is_err());
    }
}
