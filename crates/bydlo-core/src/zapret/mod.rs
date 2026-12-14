//! Closed Zapret configuration. The helper rebuilds plans locally from the selected preset.
//! Paths are relative to its private working directory, never supplied by an IPC caller.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Strategy {
    General,
    GeneralAlt,
    NativeSplit,
    NativeDisorder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GameFilter {
    Off,
    Tcp,
    Udp,
    All,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub strategy: Strategy,
    pub game_filter: GameFilter,
    pub include: String,
    pub exclude: String,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("strategy", &self.strategy)
            .field("game_filter", &self.game_filter)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum Error {
    #[error("unsupported Zapret strategy on this platform")]
    Platform,
    #[error("invalid Zapret domain at line {0}")]
    Domain(usize),
    #[error("Zapret domain list too large")]
    Size,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Windows,
    Linux,
}

impl Platform {
    pub fn strategies(self) -> &'static [Strategy] {
        match self {
            Self::Windows => &[Strategy::General, Strategy::GeneralAlt],
            Self::Linux => &[Strategy::NativeSplit, Strategy::NativeDisorder],
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Nft {
    pub create: String,
    pub remove: String,
}

pub struct Plan {
    pub platform: Platform,
    pub args: Vec<String>,
    pub nft: Option<Nft>,
    lists: Vec<(&'static str, String)>,
}

/// Domain lists can reveal user activity.
impl std::fmt::Debug for Plan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Plan")
            .field("platform", &self.platform)
            .finish_non_exhaustive()
    }
}

fn domains(text: &str) -> Result<String, Error> {
    if text.len() > 256 * 1024 {
        return Err(Error::Size);
    }
    let mut names = BTreeSet::new();
    for (i, line) in text.lines().enumerate() {
        let name = line.split('#').next().unwrap_or_default().trim();
        if name.is_empty() {
            continue;
        }
        let name = name.strip_suffix('.').unwrap_or(name);
        if name.len() > 253
            || !name.contains('.')
            || name.parse::<std::net::IpAddr>().is_ok()
            || name.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(Error::Domain(i + 1));
        }
        names.insert(name.to_ascii_lowercase());
    }
    Ok(names.into_iter().map(|name| name + "\n").collect())
}

impl Plan {
    /// Relative to the verified component root. Never search PATH.
    pub fn executable(&self) -> &'static str {
        match self.platform {
            Platform::Windows => r"bin\winws.exe",
            Platform::Linux => "nfqws",
        }
    }

    /// Additional read-only data referenced by the preset. The helper supplies
    /// these from the verified package, separately from writable session lists.
    pub fn resources(&self) -> BTreeSet<&str> {
        self.args
            .iter()
            .filter_map(|arg| arg.split_once('=').map(|(_, value)| value))
            .filter(|value| value.starts_with(r"bin\") || value.starts_with(r"lists\"))
            .filter(|value| !self.lists().any(|(name, _)| name == *value))
            .collect()
    }

    pub fn lists(&self) -> impl Iterator<Item = (&'static str, &str)> {
        self.lists.iter().map(|(name, data)| (*name, data.as_str()))
    }
}

impl Settings {
    pub fn plan(&self, platform: Platform) -> Result<Plan, Error> {
        if !platform.strategies().contains(&self.strategy) {
            return Err(Error::Platform);
        }
        let include = domains(&self.include)?;
        let exclude = domains(&self.exclude)?;
        let tcp = matches!(self.game_filter, GameFilter::Tcp | GameFilter::All);
        let udp = matches!(self.game_filter, GameFilter::Udp | GameFilter::All);
        // Only reviewed, embedded Flowseal argument templates. No batch interpreter,
        // external templates, environment expansion or executable supplied by the user.
        let template = match self.strategy {
            Strategy::General => include_str!("general.txt"),
            Strategy::GeneralAlt => include_str!("general-alt.txt"),
            Strategy::NativeSplit | Strategy::NativeDisorder => {
                return Ok(linux(self.strategy, tcp, udp, include, exclude));
            }
        };
        let args = template
            .split_ascii_whitespace()
            .map(|arg| {
                arg.replace("%BIN%", r"bin\")
                    .replace("%LISTS%", r"lists\")
                    .replace("%GameFilterTCP%", if tcp { "1024-65535" } else { "12" })
                    .replace("%GameFilterUDP%", if udp { "1024-65535" } else { "12" })
            })
            .collect();
        Ok(Plan {
            platform,
            args,
            nft: None,
            lists: vec![
                (r"lists\list-general-user.txt", include),
                (r"lists\list-exclude-user.txt", exclude),
                (r"lists\ipset-exclude-user.txt", String::new()),
            ],
        })
    }
}

fn linux(strategy: Strategy, tcp: bool, udp: bool, include: String, exclude: String) -> Plan {
    const QUEUE: u16 = 21770;
    const MARK: &str = "0x40000000";
    const TABLE: &str = "bydlo_zapret";
    let tcp = if tcp { "80,443,1024-65535" } else { "80,443" };
    let udp = if udp { "443,1024-65535" } else { "443" };
    let lists = [
        "--hostlist=default-hosts.txt",
        "--hostlist=list-general-user.txt",
        "--hostlist-exclude=list-exclude-user.txt",
    ];
    let mut args = vec![
        format!("--qnum={QUEUE}"),
        format!("--dpi-desync-fwmark={MARK}"),
        format!("--filter-tcp={tcp}"),
    ];
    args.extend(lists.map(String::from));
    args.push(
        match strategy {
            Strategy::NativeDisorder => "--dpi-desync=multidisorder",
            _ => "--dpi-desync=multisplit",
        }
        .into(),
    );
    args.extend([
        "--dpi-desync-split-pos=1,midsld".into(),
        "--new".into(),
        format!("--filter-udp={udp}"),
        "--filter-l7=quic".into(),
    ]);
    args.extend(lists.map(String::from));
    args.extend(["--dpi-desync=fake", "--dpi-desync-repeats=6"].map(String::from));
    // Submit as one exclusive transaction. Never flush or adopt a pre-existing table.
    let create = format!(
        "create table inet {TABLE}\n\
        add chain inet {TABLE} output {{ type filter hook output priority mangle; policy accept; }}\n\
        add rule inet {TABLE} output meta mark & {MARK} != 0 return\n\
        add rule inet {TABLE} output tcp dport {{ {tcp} }} queue num {QUEUE} bypass\n\
        add rule inet {TABLE} output udp dport {{ {udp} }} queue num {QUEUE} bypass\n"
    );
    Plan {
        platform: Platform::Linux,
        args,
        nft: Some(Nft {
            create,
            remove: format!("delete table inet {TABLE}\n"),
        }),
        lists: vec![
            (
                "default-hosts.txt",
                include_str!("default-hosts.txt").into(),
            ),
            ("list-general-user.txt", include),
            ("list-exclude-user.txt", exclude),
        ],
    }
}

#[cfg(test)]
mod tests;
