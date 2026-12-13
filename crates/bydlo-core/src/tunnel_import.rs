//! File import only. No path resolution, process starts or platform operations.
use crate::{import::host, profile::Secret};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{collections::BTreeMap, net::IpAddr, num::NonZeroU16};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
#[error("invalid or unsupported tunnel configuration at line {0}")]
pub struct Invalid(pub usize);

#[allow(missing_debug_implementations)]
pub struct WireGuard {
    pub private_key: Secret<[u8; 32]>,
    pub addresses: Vec<String>,
    pub dns: Vec<IpAddr>,
    pub awg: BTreeMap<String, u32>,
    pub peers: Vec<Peer>,
}
#[allow(missing_debug_implementations)]
pub struct Peer {
    pub public_key: [u8; 32],
    pub preshared_key: Option<Secret<[u8; 32]>>,
    pub endpoint: (String, NonZeroU16),
    pub allowed_ips: Vec<String>,
    pub keepalive: Option<u16>,
}
type Fields<'a> = BTreeMap<&'a str, &'a str>;
fn key(s: &str) -> Option<[u8; 32]> {
    STANDARD.decode(s).ok()?.try_into().ok()
}
fn networks(s: &str) -> Option<Vec<String>> {
    s.split(',')
        .map(|net| {
            let net = net.trim();
            let (ip, bits) = net.split_once('/')?;
            let max = if ip.parse::<IpAddr>().ok()?.is_ipv4() {
                32
            } else {
                128
            };
            (bits.parse::<u8>().ok()? <= max).then(|| net.to_owned())
        })
        .collect()
}
fn peer(mut fields: Fields<'_>) -> Option<Peer> {
    let (server, port) = fields.remove("Endpoint")?.rsplit_once(':')?;
    let endpoint = (host(server).ok()?, port.parse().ok()?);
    let public_key = key(fields.remove("PublicKey")?)?;
    let preshared_key = match fields.remove("PresharedKey") {
        Some(v) => Some(Secret::new(key(v)?)),
        None => None,
    };
    let keepalive = match fields.remove("PersistentKeepalive") {
        Some(v) => Some(v.parse().ok()?),
        None => None,
    };
    let allowed_ips = networks(fields.remove("AllowedIPs")?)?;
    fields.is_empty().then_some(Peer {
        public_key,
        preshared_key,
        endpoint,
        allowed_ips,
        keepalive,
    })
}

pub fn wireguard(input: &str) -> Result<WireGuard, Invalid> {
    if input.len() > 1024 * 1024 {
        return Err(Invalid(1));
    }
    let mut interface = Fields::new();
    let mut peers = vec![];
    let mut current = None;
    let mut started = false;
    for (i, line) in input.lines().enumerate() {
        let err = Invalid(i + 1);
        let line = line.split_once('#').map_or(line, |(s, _)| s).trim();
        match line {
            "" => continue,
            "[Interface]" if !started => {
                started = true;
                continue;
            }
            "[Peer]" if started => {
                if let Some(fields) = current.replace(Fields::new()) {
                    peers.push(peer(fields).ok_or(err)?)
                }
                continue;
            }
            _ if !started => return Err(err),
            _ => {}
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(err);
        };
        if v.trim().is_empty()
            || current
                .as_mut()
                .unwrap_or(&mut interface)
                .insert(k.trim(), v.trim())
                .is_some()
        {
            return Err(err);
        }
    }
    let end = input.lines().count().max(1);
    peers.push(current.and_then(peer).ok_or(Invalid(end))?);
    let private_key = Secret::new(
        interface
            .remove("PrivateKey")
            .and_then(key)
            .ok_or(Invalid(1))?,
    );
    let addresses = interface
        .remove("Address")
        .and_then(networks)
        .ok_or(Invalid(1))?;
    let mut dns = vec![];
    if let Some(list) = interface.remove("DNS") {
        for ip in list.split(',') {
            dns.push(ip.trim().parse().map_err(|_| Invalid(1))?)
        }
    }
    let mut awg = BTreeMap::new();
    for (k, v) in interface {
        if !matches!(
            k,
            "Jc" | "Jmin" | "Jmax" | "S1" | "S2" | "H1" | "H2" | "H3" | "H4"
        ) {
            return Err(Invalid(1));
        }
        awg.insert(k.to_owned(), v.parse().map_err(|_| Invalid(1))?);
    }
    if matches!((awg.get("Jmin"),awg.get("Jmax")),(Some(a),Some(b)) if a>b) {
        return Err(Invalid(1));
    }
    Ok(WireGuard {
        private_key,
        addresses,
        dns,
        awg,
        peers,
    })
}

/// Return only normalized allow-listed lines. Never forward the untrusted source.
pub fn openvpn(input: &str) -> Result<Secret<String>, Invalid> {
    if input.len() > 1024 * 1024 {
        return Err(Invalid(1));
    }
    let mut out = String::new();
    let mut block = None;
    let mut client = false;
    let mut remote = false;
    let mut tun = false;
    for (i, s) in input.lines().enumerate() {
        let line = s.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if !line.is_ascii() || line.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
            return Err(Invalid(i + 1));
        }
        if let Some(close) = block {
            if line == close {
                block = None
            } else if !matches!(
                line,
                "-----BEGIN CERTIFICATE-----"
                    | "-----END CERTIFICATE-----"
                    | "-----BEGIN PRIVATE KEY-----"
                    | "-----END PRIVATE KEY-----"
                    | "-----BEGIN RSA PRIVATE KEY-----"
                    | "-----END RSA PRIVATE KEY-----"
                    | "-----BEGIN OpenVPN Static key V1-----"
                    | "-----END OpenVPN Static key V1-----"
            ) && !line
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
            {
                return Err(Invalid(i + 1));
            }
        } else {
            let args: Vec<_> = line.split_ascii_whitespace().collect();
            match args.as_slice() {
                ["client"] => client = true,
                ["dev", "tun"] => tun = true,
                ["remote", server, port]
                | ["remote", server, port, "udp" | "tcp" | "tcp-client"]
                    if host(server).is_ok() && port.parse::<NonZeroU16>().is_ok() =>
                {
                    remote = true
                }
                ["proto", "tcp" | "tcp-client" | "udp" | "udp4" | "udp6"]
                | [
                    "nobind" | "persist-key" | "persist-tun" | "auth-nocache" | "auth-user-pass"
                    | "remote-random",
                ]
                | ["remote-cert-tls", "server"]
                | ["resolv-retry", "infinite"]
                | ["key-direction", "0" | "1"]
                | ["verb", "0" | "1" | "2" | "3" | "4"]
                | ["auth", "SHA256" | "SHA384" | "SHA512"] => {}
                ["cipher" | "data-ciphers", v]
                    if v.split(':').all(|c| {
                        matches!(
                            c,
                            "AES-128-GCM" | "AES-256-GCM" | "CHACHA20-POLY1305" | "AES-256-CBC"
                        )
                    }) => {}
                ["<ca>"] => block = Some("</ca>"),
                ["<cert>"] => block = Some("</cert>"),
                ["<key>"] => block = Some("</key>"),
                ["<tls-auth>"] => block = Some("</tls-auth>"),
                ["<tls-crypt>"] => block = Some("</tls-crypt>"),
                _ => return Err(Invalid(i + 1)),
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    if !client || !tun || !remote || block.is_some() {
        return Err(Invalid(input.lines().count().max(1)));
    }
    Ok(Secret::new(out))
}

/// Explicit WireGuard URI dialect. Reuse the same key and network validation as .conf.
pub fn wireguard_link(input: &str) -> Result<WireGuard, Invalid> {
    let url = url::Url::parse(input).map_err(|_| Invalid(0))?;
    if url.scheme() != "wireguard" || url.password().is_some() || !matches!(url.path(), "" | "/") {
        return Err(Invalid(0));
    }
    let private = crate::import::decode(url.username()).map_err(|_| Invalid(0))?;
    let server = url.host_str().ok_or(Invalid(0))?;
    let port = url.port().ok_or(Invalid(0))?;
    let mut interface = format!("[Interface]\nPrivateKey={private}\n");
    let mut peer = format!("[Peer]\nEndpoint={server}:{port}\n");
    let mut allowed = false;
    for param in url.query().unwrap_or_default().split('&') {
        let (name, value) = param.split_once('=').ok_or(Invalid(0))?;
        let value = crate::import::decode(value).map_err(|_| Invalid(0))?;
        let (section, field) = match name {
            "address" => (&mut interface, "Address"),
            "dns" => (&mut interface, "DNS"),
            "publickey" | "publicKey" => (&mut peer, "PublicKey"),
            "presharedkey" | "preSharedKey" => (&mut peer, "PresharedKey"),
            "allowedips" | "allowedIPs" => {
                allowed = true;
                (&mut peer, "AllowedIPs")
            }
            "keepalive" => (&mut peer, "PersistentKeepalive"),
            _ => return Err(Invalid(0)),
        };
        section.push_str(&format!("{field}={value}\n"));
    }
    if !allowed {
        peer.push_str("AllowedIPs=0.0.0.0/0,::/0\n")
    }
    wireguard(&(interface + &peer))
}
