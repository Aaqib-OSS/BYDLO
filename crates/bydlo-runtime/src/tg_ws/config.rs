//! User-selected transport and listener options. No background refresh by default.
use super::{DEADLINE, Error, Result};
use std::{collections::BTreeMap, net::Ipv4Addr};
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

#[derive(Clone, Debug)]
pub struct Config {
    pub port: u16,
    /// A specific private interface. Wildcard and public addresses are rejected.
    pub listen: Ipv4Addr,
    /// Require PROXY v1 from this peer only. The header never grants access.
    pub trusted_proxy: Option<Ipv4Addr>,
    pub dc_ips: BTreeMap<u16, Ipv4Addr>,
    pub force_test_dc: bool,
    pub tcp_fallback: bool,
    pub pool_size: usize,
    pub buffer_size: usize,
    pub cf_domains: Vec<String>,
    pub worker_domains: Vec<String>,
    pub refresh_domains: bool,
    pub http2_media: bool,
    /// Explicit opt-in for unencrypted CF WebSockets.
    pub plain_cf: bool,
    pub fake_tls_domain: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            port: 1443,
            listen: Ipv4Addr::LOCALHOST,
            trusted_proxy: None,
            dc_ips: BTreeMap::new(),
            force_test_dc: false,
            tcp_fallback: true,
            pool_size: 0,
            buffer_size: 256 * 1024,
            cf_domains: Vec::new(),
            worker_domains: Vec::new(),
            refresh_domains: false,
            http2_media: true,
            plain_cf: false,
            fake_tls_domain: None,
        }
    }
}

fn local(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private()
}

fn domain(name: &str) -> bool {
    name.len() <= 245
        && name.contains('.')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && name
            .rsplit('.')
            .next()
            .is_some_and(|t| t.len() > 1 && t.bytes().all(|b| b.is_ascii_alphabetic()))
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        if (1..1024).contains(&self.port) {
            return Err(Error::Port);
        }
        if !local(self.listen)
            || self.trusted_proxy.is_some_and(|ip| !local(ip))
            || self.pool_size > 16
            || !(4096..=1024 * 1024).contains(&self.buffer_size)
            || self.cf_domains.len() + self.worker_domains.len() > 128
            || self.dc_ips.iter().any(|(&id, ip)| {
                !matches!(id, 1..=5 | 203)
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_broadcast()
            })
            || self
                .cf_domains
                .iter()
                .chain(&self.worker_domains)
                .chain(&self.fake_tls_domain)
                .any(|s| !domain(s))
        {
            return Err(Error::Config);
        }
        Ok(())
    }
}

pub(super) fn check_peer(config: &Config, peer: Ipv4Addr) -> Result<()> {
    if !local(peer) || config.trusted_proxy.is_some_and(|ip| ip != peer) {
        return Err(Error::Peer);
    }
    Ok(())
}

pub(super) async fn proxy_header(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<()> {
    let mut line = Vec::new();
    while line.len() < 108 {
        let buf = reader.fill_buf().await?;
        let byte = *buf.first().ok_or(Error::Peer)?;
        reader.consume(1);
        line.push(byte);
        if byte == b'\n' {
            break;
        }
    }
    let text = std::str::from_utf8(&line)
        .map_err(|_| Error::Peer)?
        .strip_suffix("\r\n")
        .ok_or(Error::Peer)?;
    let parts: Vec<_> = text.split(' ').collect();
    match parts.as_slice() {
        ["PROXY", "UNKNOWN", ..] => Ok(()),
        ["PROXY", family, from, to, src, dst]
            if [from, to].iter().all(|ip| match *family {
                "TCP4" => ip.parse::<Ipv4Addr>().is_ok(),
                "TCP6" => ip.parse::<std::net::Ipv6Addr>().is_ok(),
                _ => false,
            }) && src.parse::<u16>().is_ok()
                && dst.parse::<u16>().is_ok() =>
        {
            Ok(())
        }
        _ => Err(Error::Peer),
    }
}

// Flowseal v1.12.0 publishes its domain list in a rotated alphabet.
pub(super) fn parse_list(text: &str) -> Result<Vec<String>> {
    let mut list = Vec::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|s| !s.starts_with('#') && domain(s))
    {
        let name = line.to_ascii_lowercase();
        let decoded = if let Some(base) = name.strip_suffix(".com") {
            let n = (base.bytes().filter(u8::is_ascii_alphabetic).count() % 26) as u8;
            let prefix: String = base
                .bytes()
                .map(|b| {
                    if b.is_ascii_lowercase() {
                        (b'a' + (b - b'a' + 26 - n) % 26) as char
                    } else {
                        b as char
                    }
                })
                .collect();
            format!("{prefix}.co.uk")
        } else {
            name
        };
        if domain(&decoded) && !list.contains(&decoded) {
            list.push(decoded)
        }
        if list.len() == 64 {
            break;
        }
    }
    if list.len() < 3 {
        return Err(Error::Domains);
    }
    Ok(list)
}

pub(super) async fn refresh(log: &super::Journal) -> Result<Vec<String>> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(DEADLINE)
        .build()
        .map_err(|_| Error::Domains)?;
    log("raw.githubusercontent.com");
    let mut response=client.get("https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt").send().await.map_err(|_|Error::Domains)?;
    if !response.status().is_success() {
        return Err(Error::Domains);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Domains)? {
        if bytes.len() + chunk.len() > 65536 {
            return Err(Error::Domains);
        }
        bytes.extend_from_slice(&chunk);
    }
    parse_list(std::str::from_utf8(&bytes).map_err(|_| Error::Domains)?)
}
