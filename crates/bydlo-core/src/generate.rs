//! Pure engine configuration. No engine execution or system routing here.
mod amneziawg;
mod device;
use crate::{
    config_import::Engine,
    profile::{Credentials, ImportedProfile, Protocol, Secret},
    tunnel_import::WireGuard,
};
pub use amneziawg::{Device as AmneziaWg, Prefix, amneziawg, amneziawg_conf};
use base64::{Engine as _, engine::general_purpose::STANDARD};
pub use device::{DEVICE_DNS, linux_tun, windows_tun};
use serde_json::{Value, json};
use std::num::NonZeroU16;
use thiserror::Error;

#[derive(Debug, Clone, Copy)]
pub enum Mode {
    Proxy(NonZeroU16),
    Tun,
}
#[derive(Debug, Clone, Copy)]
pub enum Routing<'a> {
    All,
    /// Bare domain suffixes supplied by the offline rules bundle.
    ExceptRussian(&'a [&'a str]),
}
impl Routing<'static> {
    /// Offline suffixes for .ru, .su and .рф. No GeoIP lookup or network access.
    pub const EXCEPT_RUSSIAN: Self = Self::ExceptRussian(&["ru", "su", "xn--p1ai"]);
}

#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum Error {
    #[error("unsupported component schema")]
    Schema,
    #[error("protocol unavailable for this engine")]
    Protocol,
    #[error("credentials do not match profile")]
    Credentials,
    #[error("unsupported transport or protocol option")]
    Option,
    #[error("missing or invalid offline domain list")]
    Rules,
}
type Result<T> = std::result::Result<T, Error>;
pub fn schema(engine: Engine) -> Result<String> {
    let lock: Value =
        serde_json::from_str(include_str!("../../../components/components.lock.json"))
            .map_err(|_| Error::Schema)?;
    let (key, supported) = match engine {
        Engine::SingBox => ("sing-box", "1.14.9"),
        Engine::Xray => ("xray", "26.11.9"),
    };
    lock[key]["schema"]
        .as_str()
        .filter(|s| *s == supported)
        .map(str::to_owned)
        .ok_or(Error::Schema)
}

const LOCAL: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];
fn base(engine: Engine, mode: Mode, routing: Routing<'_>) -> Result<Value> {
    schema(engine)?;
    let mut doc = match engine {
        Engine::SingBox => {
            let inbound = match mode {
                Mode::Proxy(port) => {
                    json!({"type":"mixed","listen":"127.0.0.1","listen_port":port})
                }
                Mode::Tun => {
                    json!({"type":"tun","address":["172.19.0.1/30","fdfe:dcba:9876::1/126"],"auto_route":false})
                }
            };
            json!({"dns":{"servers":[{"type":"local","tag":"local"}]},"log":{"disabled":true},"inbounds":[inbound],"outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"default_domain_resolver":"local","final":"proxy","rules":[{"ip_cidr":LOCAL,"action":"route","outbound":"direct"}]}})
        }
        Engine::Xray => {
            let inbound = match mode {
                Mode::Proxy(port) => {
                    json!({"protocol":"socks","listen":"127.0.0.1","port":port,"settings":{"udp":true}})
                }
                Mode::Tun => json!({"protocol":"tun","settings":{"mtu":1500}}),
            };
            json!({"log":{"loglevel":"none"},"inbounds":[inbound],"outbounds":[{"protocol":"freedom","tag":"direct"}],
            "routing":{"rules":[{"type":"field","ip":LOCAL,"outboundTag":"direct"}]}})
        }
    };
    if let Routing::ExceptRussian(domains) = routing {
        if domains.is_empty()
            || domains.iter().any(|d| {
                d.len() > 253
                    || d.parse::<std::net::IpAddr>().is_ok()
                    || d.split('.').any(|label| {
                        !(1..=63).contains(&label.len())
                            || label.starts_with('-')
                            || label.ends_with('-')
                            || !label
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                    })
            })
        {
            return Err(Error::Rules);
        }

        // TUN supplies destination IPs. Use visible names only for routing, keeping
        // the original destination and the proxy fallback for unknown names.
        if matches!(mode, Mode::Tun) {
            let protocols = ["http", "tls", "quic"];
            match engine {
                Engine::SingBox => doc["route"]["rules"]
                    .as_array_mut()
                    .ok_or(Error::Schema)?
                    .push(json!({"action":"sniff","sniffer":protocols})),
                Engine::Xray => {
                    doc["inbounds"][0]["sniffing"] =
                        json!({"enabled":true,"destOverride":protocols,"routeOnly":true})
                }
            }
        }
        let domains = domains
            .iter()
            .map(|d| d.to_ascii_lowercase())
            .collect::<std::collections::BTreeSet<_>>();
        let (section, rule) = match engine {
            Engine::SingBox => (
                "route",
                json!({"domain_suffix":domains,"action":"route","outbound":"direct"}),
            ),
            Engine::Xray => {
                let names = domains
                    .iter()
                    .map(|d| format!("domain:{d}"))
                    .collect::<Vec<_>>();
                (
                    "routing",
                    json!({"type":"field","domain":names,"outboundTag":"direct"}),
                )
            }
        };
        doc[section]["rules"]
            .as_array_mut()
            .ok_or(Error::Schema)?
            .push(rule);
    }
    Ok(doc)
}

pub fn generate(
    engine: Engine,
    input: &ImportedProfile,
    mode: Mode,
    routing: Routing<'_>,
) -> Result<Secret<String>> {
    let mut doc = base(engine, mode, routing)?;
    let p = &input.profile;
    let sing = matches!(engine, Engine::SingBox);
    let mut server = json!({"address":p.host,"port":p.port});
    let (kind, mut auth) = match (&p.protocol, &input.credentials) {
        // OpenVPN is a separate engine and never becomes a proxy outbound.
        (Protocol::OpenVpn, _) => return Err(Error::Protocol),
        (Protocol::Socks | Protocol::Http, credentials) => {
            let kind = if matches!(p.protocol, Protocol::Socks) {
                "socks"
            } else {
                "http"
            };
            let auth = match credentials {
                Credentials::Anonymous => json!({}),
                Credentials::Login { username, password } if sing => {
                    json!({"username":username.expose(),"password":password.expose()})
                }
                Credentials::Login { username, password } => {
                    json!({"users":[{"user":username.expose(),"pass":password.expose()}]})
                }
                _ => return Err(Error::Credentials),
            };
            (kind, auth)
        }
        (Protocol::Vless, Credentials::Uuid(id)) => {
            ("vless", json!({"uuid":id.expose().to_string()}))
        }
        (Protocol::Vmess { alter_id, cipher }, Credentials::Uuid(id)) => (
            "vmess",
            json!({"uuid":id.expose().to_string(),"alter_id":alter_id,"security":cipher.as_deref().unwrap_or("auto")}),
        ),
        (Protocol::Trojan, Credentials::Password(password)) => {
            ("trojan", json!({"password":password.expose()}))
        }
        (Protocol::Shadowsocks { method }, Credentials::Password(password)) => (
            "shadowsocks",
            json!({"method":method,"password":password.expose()}),
        ),
        (Protocol::Hysteria2, Credentials::Password(password)) => {
            ("hysteria2", json!({"password":password.expose()}))
        }
        (Protocol::Tuic, Credentials::Tuic { uuid, password }) => (
            "tuic",
            json!({"uuid":uuid.expose().to_string(),"password":password.expose()}),
        ),
        _ => return Err(Error::Credentials),
    };
    let quic = matches!(kind, "hysteria2" | "tuic");
    if quic && !sing {
        return Err(Error::Protocol);
    }
    let ws = match p.transport.as_deref() {
        None | Some("tcp" | "raw") => false,
        Some("ws") if matches!(kind, "vless" | "vmess" | "trojan") => true,
        _ => return Err(Error::Option),
    };
    let required = quic || kind == "trojan";
    let security = p
        .security
        .as_deref()
        .unwrap_or(if required { "tls" } else { "none" });
    let reality = security == "reality" && kind == "vless";
    let mut tls = match security {
        "none" if !required => Value::Null,
        "tls" if kind != "shadowsocks" => json!({}),
        _ if reality => json!({}),
        _ => return Err(Error::Option),
    };
    let mut websocket = json!({});
    let mut fingerprint = None;
    let mut public_key = None;
    let mut short_id = "";
    for (key, value) in input.options.expose() {
        match key.as_str() {
            "encryption" if kind == "vless" && value == "none" => (),
            "flow" if kind == "vless" => auth["flow"] = json!(value),
            "path" | "host" if ws && value.chars().any(char::is_control) => {
                return Err(Error::Option);
            }
            "path" if ws => websocket["path"] = json!(value),
            "host" if ws && sing => websocket["headers"] = json!({"Host":value}),
            "host" if ws => websocket["host"] = json!(value),
            "serviceName" | "path" | "host" | "type"
                if kind == "vmess" && (value.is_empty() || value == "none") => {}
            "fp" if !tls.is_null() => fingerprint = Some(value.as_str()),
            "pbk" if reality && !value.is_empty() => public_key = Some(value),
            "sid" if reality => short_id = value,
            "alpn" if !tls.is_null() => tls["alpn"] = json!(value.split(',').collect::<Vec<_>>()),
            _ => return Err(Error::Option),
        }
    }
    if !tls.is_null() {
        if let Some(name) = &p.server_name {
            tls[if sing { "server_name" } else { "serverName" }] = json!(name)
        }
        if reality {
            let key = public_key.ok_or(Error::Option)?;
            if sing {
                tls["reality"] = json!({"enabled":true,"public_key":key,"short_id":short_id})
            } else {
                tls["password"] = json!(key);
                tls["shortId"] = json!(short_id)
            }
            fingerprint.get_or_insert("chrome");
        }
        if !sing && !reality {
            // Xray verifies against its bundled roots unless told otherwise; use
            // the system store like sing-box, so user-installed CAs are trusted.
            tls["useSystemCA"] = json!(true)
        }
        if let Some(fp) = fingerprint {
            if sing {
                tls["utls"] = json!({"enabled":true,"fingerprint":fp})
            } else {
                tls["fingerprint"] = json!(fp)
            }
        }
    }
    let outbound = if sing {
        auth["type"] = json!(kind);
        auth["tag"] = json!("proxy");
        auth["server"] = json!(p.host);
        auth["server_port"] = json!(p.port);
        if !tls.is_null() {
            tls["enabled"] = json!(true);
            auth["tls"] = tls
        }
        if ws {
            websocket["type"] = json!("ws");
            auth["transport"] = websocket
        }
        auth
    } else {
        let settings = if matches!(kind, "vless" | "vmess") {
            auth["id"] = auth["uuid"].take();
            auth.as_object_mut()
                .ok_or(Error::Credentials)?
                .remove("uuid");
            if kind == "vless" {
                auth["encryption"] = json!("none")
            } else {
                auth["alterId"] = auth
                    .as_object_mut()
                    .and_then(|a| a.remove("alter_id"))
                    .ok_or(Error::Credentials)?
            }
            server["users"] = json!([auth]);
            json!({"vnext":[server]})
        } else {
            auth["address"] = json!(p.host);
            auth["port"] = json!(p.port);
            json!({"servers":[auth]})
        };
        let mut stream = json!({"network":if ws{"ws"}else{"raw"},"security":security});
        if ws {
            stream["wsSettings"] = websocket
        }
        if !tls.is_null() {
            stream[if reality {
                "realitySettings"
            } else {
                "tlsSettings"
            }] = tls
        }
        json!({"protocol":kind,"tag":"proxy","settings":settings,"streamSettings":stream})
    };
    doc["outbounds"]
        .as_array_mut()
        .ok_or(Error::Schema)?
        .insert(0, outbound);
    Ok(Secret::new(doc.to_string()))
}

pub fn wireguard(wg: &WireGuard, mode: Mode, routing: Routing<'_>) -> Result<Secret<String>> {
    if !wg.awg.is_empty() {
        return Err(Error::Protocol);
    }
    let mut doc = base(Engine::SingBox, mode, routing)?;
    let mut peers = Vec::new();
    for peer in &wg.peers {
        let mut item = json!({"address":peer.endpoint.0,"port":peer.endpoint.1,"public_key":STANDARD.encode(peer.public_key),"allowed_ips":peer.allowed_ips});
        if let Some(key) = &peer.preshared_key {
            item["pre_shared_key"] = json!(STANDARD.encode(key.expose()));
        }
        if let Some(interval) = peer.keepalive {
            item["persistent_keepalive_interval"] = json!(interval);
        }
        peers.push(item);
    }
    doc["endpoints"] = json!([{"type":"wireguard","tag":"proxy","address":wg.addresses,"private_key":STANDARD.encode(wg.private_key.expose()),"peers":peers}]);
    Ok(Secret::new(doc.to_string()))
}
