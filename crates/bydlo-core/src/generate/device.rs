//! Reconstruct the privileged engine document from a closed subset of our generator.
//! Never forward the caller's JSON text (including duplicate fields) to the child.
use super::*;
use std::net::Ipv4Addr;

/// Resolver used in Linux device mode. The system resolver points at it through the
/// tunnel; the engine itself reaches it directly with marked sockets to look up the
/// proxy server name, so name resolution never loops back into the tunnel.
pub const DEVICE_DNS: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

fn fields(value: &Value, allowed: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|o| o.keys().all(|k| allowed.contains(&k.as_str())))
}
fn text(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| s.len() <= 4096 && !s.chars().any(char::is_control))
}
fn valid_tls(t: &Value) -> bool {
    fields(t, &["enabled", "server_name", "alpn", "reality", "utls"])
        && t["enabled"] == true
        && t.get("server_name").is_none_or(text)
        && t.get("alpn")
            .is_none_or(|a| a.as_array().is_some_and(|values| values.iter().all(text)))
        && t.get("reality").is_none_or(|r| {
            fields(r, &["enabled", "public_key", "short_id"])
                && r["enabled"] == true
                && text(&r["public_key"])
                && text(&r["short_id"])
        })
        && t.get("utls").is_none_or(|u| {
            fields(u, &["enabled", "fingerprint"])
                && u["enabled"] == true
                && text(&u["fingerprint"])
        })
}
fn host(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        !s.is_empty()
            && s.len() <= 253
            && s.chars().all(|c| c.is_alphanumeric() || ".:-_".contains(c))
    })
}
fn port(v: &Value) -> bool {
    v.as_u64().is_some_and(|p| (1..=65535).contains(&p))
}
fn texts(v: &Value) -> bool {
    v.as_object().is_some_and(|o| o.values().all(text))
}
fn valid_outbound(o: &Value) -> bool {
    let Some(kind) = o["type"].as_str() else {
        return false;
    };
    let auth: &[&str] = match kind {
        "http" | "socks" => &["username", "password"],
        "vless" => &["uuid", "flow"],
        "vmess" => &["uuid", "alter_id", "security"],
        "trojan" | "hysteria2" => &["password"],
        "shadowsocks" => &["method", "password"],
        "tuic" => &["uuid", "password"],
        _ => return false,
    };
    o["tag"] == "proxy"
        && host(&o["server"])
        && port(&o["server_port"])
        && o.as_object().is_some_and(|obj| {
            obj.iter().all(|(key, value)| match key.as_str() {
                "type" | "tag" | "server" | "server_port" => true,
                "tls" => valid_tls(value),
                "transport" => {
                    fields(value, &["type", "path", "headers"])
                        && value["type"] == "ws"
                        && value.get("path").is_none_or(text)
                        && value
                            .get("headers")
                            .is_none_or(|h| fields(h, &["Host"]) && text(&h["Host"]))
                }
                "alter_id" if kind == "vmess" => value.is_u64(),
                key => auth.contains(&key) && text(value),
            })
        })
}

/// Rebuild the generated device document around a validated proxy outbound.
fn rebuild(engine: Engine, input: &str) -> Result<Value> {
    let supplied: Value = serde_json::from_str(input).map_err(|_| Error::Option)?;
    let proxy = &supplied["outbounds"][0];
    let valid = match engine {
        Engine::SingBox => valid_outbound(proxy),
        Engine::Xray => valid_xray_outbound(proxy),
    };
    if !valid {
        return Err(Error::Option);
    }
    for routing in [Routing::All, Routing::EXCEPT_RUSSIAN] {
        let mut doc = base(engine, Mode::Tun, routing)?;
        doc["outbounds"]
            .as_array_mut()
            .ok_or(Error::Schema)?
            .insert(0, proxy.clone());
        if supplied == doc {
            return Ok(doc);
        }
    }
    Err(Error::Option)
}

/// A random session id, never a caller-selected interface or route.
pub fn windows_tun(input: &str, session: u64) -> Result<Secret<String>> {
    let mut doc = rebuild(Engine::SingBox, input)?;
    let tun = &mut doc["inbounds"][0];
    tun["interface_name"] = json!(format!("BYDLO-{session:016x}"));
    tun["auto_route"] = json!(true);
    tun["dns_mode"] = json!("native");
    doc["route"]["auto_detect_interface"] = json!(true);
    Ok(Secret::new(doc.to_string()))
}

fn valid_xray_outbound(o: &Value) -> bool {
    let Some(kind) = o["protocol"].as_str() else {
        return false;
    };
    let (list, server, user): (&str, &[&str], &[&str]) = match kind {
        "socks" | "http" => ("servers", &["address", "port", "users"], &["user", "pass"]),
        "trojan" => ("servers", &["address", "port", "password"], &[]),
        "shadowsocks" => ("servers", &["address", "port", "method", "password"], &[]),
        "vless" => (
            "vnext",
            &["address", "port", "users"],
            &["id", "encryption", "flow"],
        ),
        "vmess" => (
            "vnext",
            &["address", "port", "users"],
            &["id", "alterId", "security"],
        ),
        _ => return false,
    };
    let valid_user = |u: &Value| {
        fields(u, user)
            && u.as_object().is_some_and(|m| {
                m.iter()
                    .all(|(k, v)| if k == "alterId" { v.is_u64() } else { text(v) })
            })
    };
    let valid_server = |s: &Value| {
        fields(s, server)
            && host(&s["address"])
            && port(&s["port"])
            && s.as_object().is_some_and(|m| {
                m.iter().all(|(k, v)| match k.as_str() {
                    "address" | "port" => true,
                    "users" => v
                        .as_array()
                        .is_some_and(|u| u.len() == 1 && valid_user(&u[0])),
                    _ => text(v),
                })
            })
    };
    let stream = &o["streamSettings"];
    let tls = |t: &Value, keys: &[&str]| {
        fields(t, keys)
            && t.as_object().is_some_and(|m| {
                m.iter().all(|(k, v)| match k.as_str() {
                    "useSystemCA" => v == true,
                    "alpn" => v.as_array().is_some_and(|a| a.iter().all(text)),
                    _ => text(v),
                })
            })
    };
    fields(o, &["protocol", "tag", "settings", "streamSettings"])
        && o["tag"] == "proxy"
        && fields(&o["settings"], &[list])
        && o["settings"][list]
            .as_array()
            .is_some_and(|a| a.len() == 1 && valid_server(&a[0]))
        && fields(
            stream,
            &[
                "network",
                "security",
                "wsSettings",
                "tlsSettings",
                "realitySettings",
            ],
        )
        && matches!(stream["network"].as_str(), Some("ws" | "raw"))
        && matches!(
            stream["security"].as_str(),
            Some("none" | "tls" | "reality")
        )
        && stream
            .get("wsSettings")
            .is_none_or(|w| fields(w, &["path", "host"]) && texts(w))
        && stream
            .get("tlsSettings")
            .is_none_or(|t| tls(t, &["serverName", "alpn", "fingerprint", "useSystemCA"]))
        && stream.get("realitySettings").is_none_or(|t| {
            tls(
                t,
                &["serverName", "alpn", "password", "shortId", "fingerprint"],
            )
        })
}

/// Linux interface names chosen by the helper: lowercase ASCII, at most 15 bytes.
fn valid_interface(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

/// Linux device document for an interface and socket mark chosen by the helper.
/// The engine never routes; the helper owns routes, rules and DNS. Engine sockets
/// carry `mark` so the helper's policy rule sends them past the tunnel.
pub fn linux_tun(
    engine: Engine,
    input: &str,
    interface: &str,
    mark: u32,
) -> Result<Secret<String>> {
    if !valid_interface(interface) || mark == 0 {
        return Err(Error::Option);
    }
    let mut doc = rebuild(engine, input)?;
    let dns = DEVICE_DNS.to_string();
    match engine {
        Engine::SingBox => {
            let tun = &mut doc["inbounds"][0];
            tun["interface_name"] = json!(interface);
            tun["auto_route"] = json!(false);
            doc["route"]["default_mark"] = json!(mark);
            // Same tag, so `default_domain_resolver` keeps pointing at it.
            doc["dns"]["servers"] = json!([{"type":"udp","tag":"local","server":dns}]);
        }
        Engine::Xray => {
            doc["inbounds"][0]["settings"]["name"] = json!(interface);
            doc["dns"] = json!({"servers":[dns],"tag":"bootstrap"});
            doc["routing"]["rules"]
                .as_array_mut()
                .ok_or(Error::Schema)?
                .insert(
                    0,
                    json!({"type":"field","inboundTag":["bootstrap"],"outboundTag":"direct"}),
                );
            for outbound in doc["outbounds"]
                .as_array_mut()
                .ok_or(Error::Schema)?
                .iter_mut()
            {
                let proxy = outbound["tag"] == "proxy";
                let sockopt = &mut outbound["streamSettings"]["sockopt"];
                sockopt["mark"] = json!(mark);
                if proxy {
                    // Resolve the server name with the internal, marked resolver.
                    sockopt["domainStrategy"] = json!("UseIP");
                }
            }
        }
    }
    Ok(Secret::new(doc.to_string()))
}

/// Windows aliases come from IP Helper, never from the IPC request.
pub fn windows_xray(input: &str, session: u64, uplink: &str) -> Result<Secret<String>> {
    if uplink.is_empty()
        || uplink.chars().any(char::is_control)
        || uplink.to_ascii_uppercase().starts_with("BYDLO-")
    {
        return Err(Error::Option);
    }
    let mut doc = rebuild(Engine::Xray, input)?;
    bind_xray(&mut doc, &format!("BYDLO-{session:016x}"), uplink)?;
    Ok(Secret::new(doc.to_string()))
}

fn bind_xray(doc: &mut Value, link: &str, uplink: &str) -> Result<()> {
    let dns = DEVICE_DNS.to_string();
    doc["inbounds"][0]["settings"]["name"] = json!(link);
    doc["dns"] = json!({"servers":[dns],"tag":"bootstrap"});
    doc["routing"]["rules"]
        .as_array_mut()
        .ok_or(Error::Schema)?
        .insert(
            0,
            json!({"type":"field","inboundTag":["bootstrap"],"outboundTag":"direct"}),
        );
    for outbound in doc["outbounds"].as_array_mut().ok_or(Error::Schema)? {
        let proxy = outbound["tag"] == "proxy";
        let opts = &mut outbound["streamSettings"]["sockopt"];
        opts["interface"] = json!(uplink);
        if proxy {
            opts["domainStrategy"] = json!("ForceIP");
        }
    }
    Ok(())
}

/// Darwin engines allocate the requested utun unit and configure its addresses.
/// Bind outbound sockets to the original interface before installing split defaults.
pub fn mac_tun(engine: Engine, input: &str, link: &str, uplink: &str) -> Result<Secret<String>> {
    if !link
        .strip_prefix("utun")
        .is_some_and(|s| s.parse::<u16>().is_ok())
        || !valid_interface(uplink)
        || uplink.starts_with("utun")
    {
        return Err(Error::Option);
    }
    let mut doc = rebuild(engine, input)?;
    let dns = DEVICE_DNS.to_string();
    match engine {
        Engine::SingBox => {
            let tun = &mut doc["inbounds"][0];
            tun["interface_name"] = json!(link);
            tun["mtu"] = json!(1500);
            tun["dns_mode"] = json!("disabled");
            doc["route"]["default_interface"] = json!(uplink);
            doc["dns"]["servers"] =
                json!([{"type":"udp","tag":"local","server":dns,"bind_interface":uplink}]);
        }
        Engine::Xray => {
            bind_xray(&mut doc, link, uplink)?;
        }
    }
    Ok(Secret::new(doc.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_generated_device_settings_can_cross_the_service_boundary() {
        let p = crate::import::parse_link("https://user:fake-secret@example.org:443").unwrap();
        for routing in [Routing::All, Routing::EXCEPT_RUSSIAN] {
            let original = generate(Engine::SingBox, &p, Mode::Tun, routing).unwrap();
            let checked = windows_tun(original.expose(), 42).unwrap();
            let doc: Value = serde_json::from_str(checked.expose()).unwrap();
            assert_eq!(
                doc["inbounds"][0]["interface_name"],
                "BYDLO-000000000000002a"
            );
            assert_eq!(doc["inbounds"][0]["auto_route"], true);
            assert!(windows_tun(checked.expose(), 1).is_err());
            for pointer in [
                "/log",
                "/outbounds/0/tls",
                "/outbounds/0/server",
                "/route",
                "/inbounds/0",
            ] {
                let mut bad: Value = serde_json::from_str(original.expose()).unwrap();
                *bad.pointer_mut(pointer).unwrap() = json!({"file":"untrusted"});
                assert!(windows_tun(&bad.to_string(), 1).is_err());
            }
        }
    }

    fn sample(engine: Engine, link: &str, routing: Routing<'_>) -> Secret<String> {
        let p = crate::import::parse_link(link).unwrap();
        generate(engine, &p, Mode::Tun, routing).unwrap()
    }

    #[test]
    fn windows_xray_binds_bootstrap_and_proxy_to_the_original_interface() {
        for routing in [Routing::All, Routing::EXCEPT_RUSSIAN] {
            let input = sample(Engine::Xray, "https://u:p@example.org:443", routing);
            let checked = windows_xray(input.expose(), 42, "Ethernet 2").unwrap();
            let doc: Value = serde_json::from_str(checked.expose()).unwrap();
            assert_eq!(
                doc["inbounds"][0]["settings"]["name"],
                "BYDLO-000000000000002a"
            );
            assert_eq!(doc["routing"]["rules"][0]["outboundTag"], "direct");
            for o in doc["outbounds"].as_array().unwrap() {
                assert_eq!(o["streamSettings"]["sockopt"]["interface"], "Ethernet 2");
            }
            assert_eq!(
                doc["outbounds"][0]["streamSettings"]["sockopt"]["domainStrategy"],
                "ForceIP"
            );
            assert!(windows_xray(checked.expose(), 1, "Ethernet").is_err());
            assert!(windows_xray(input.expose(), 1, "bydlo-42").is_err());
            let mut bad: Value = serde_json::from_str(input.expose()).unwrap();
            bad["inbounds"][0]["settings"]["autoSystemRoutingTable"] = json!(["0.0.0.0/0"]);
            assert!(windows_xray(&bad.to_string(), 1, "Ethernet").is_err());
        }
    }

    #[test]
    fn linux_device_documents_mark_engine_sockets_and_never_route() {
        let links = [
            "https://user:fake-secret@example.org:443",
            "vless://00000000-0000-4000-8000-000000000001@example.org:443?security=reality&pbk=fake-key&sid=ab&type=tcp&flow=xtls-rprx-vision",
            "trojan://fake-secret@example.org:443?type=ws&path=%2Fws&host=cdn.example.org",
        ];
        for engine in [Engine::SingBox, Engine::Xray] {
            for link in links {
                for routing in [Routing::All, Routing::EXCEPT_RUSSIAN] {
                    let original = sample(engine, link, routing);
                    let mac = mac_tun(engine, original.expose(), "utun12", "en0").unwrap();
                    assert!(mac.expose().contains("utun12") && mac.expose().contains("en0"));
                    assert!(mac_tun(engine, original.expose(), "en1", "en0").is_err());
                    let checked = linux_tun(engine, original.expose(), "bydlo0000002a", 0x6279)
                        .unwrap_or_else(|e| panic!("{engine:?} {link}: {e}"));
                    let doc: Value = serde_json::from_str(checked.expose()).unwrap();
                    match engine {
                        Engine::SingBox => {
                            assert_eq!(doc["inbounds"][0]["interface_name"], "bydlo0000002a");
                            assert_eq!(doc["inbounds"][0]["auto_route"], false);
                            assert_eq!(doc["route"]["default_mark"], 0x6279);
                            assert!(doc["route"].get("auto_detect_interface").is_none());
                            assert_eq!(doc["dns"]["servers"][0]["server"], "1.1.1.1");
                        }
                        Engine::Xray => {
                            assert_eq!(doc["inbounds"][0]["settings"]["name"], "bydlo0000002a");
                            for o in doc["outbounds"].as_array().unwrap() {
                                assert_eq!(o["streamSettings"]["sockopt"]["mark"], 0x6279);
                            }
                            assert_eq!(doc["routing"]["rules"][0]["outboundTag"], "direct");
                            assert_eq!(doc["dns"]["tag"], "bootstrap");
                        }
                    }
                    // A checked document is not a generated one and cannot be replayed.
                    assert!(linux_tun(engine, checked.expose(), "bydlo1", 1).is_err());
                }
            }
        }
    }

    #[test]
    fn linux_device_refuses_foreign_fields_names_and_engines() {
        let sing = sample(Engine::SingBox, "https://u:p@example.org:443", Routing::All);
        let xray = sample(Engine::Xray, "https://u:p@example.org:443", Routing::All);
        for name in ["", "eth0 ", "BYDLO", "bydlo0123456789ab", "../x"] {
            assert!(
                linux_tun(Engine::SingBox, sing.expose(), name, 1).is_err(),
                "{name:?}"
            );
        }
        assert!(linux_tun(Engine::SingBox, sing.expose(), "bydlo1", 0).is_err());
        assert!(linux_tun(Engine::Xray, sing.expose(), "bydlo1", 1).is_err());
        assert!(linux_tun(Engine::SingBox, xray.expose(), "bydlo1", 1).is_err());
        for pointer in [
            "/log",
            "/routing",
            "/inbounds/0",
            "/outbounds/0/settings",
            "/outbounds/0/streamSettings",
            "/outbounds/0/settings/servers/0/users/0",
            "/outbounds/1",
        ] {
            let mut bad: Value = serde_json::from_str(xray.expose()).unwrap();
            *bad.pointer_mut(pointer).unwrap() = json!({"file":"untrusted"});
            assert!(
                linux_tun(Engine::Xray, &bad.to_string(), "bydlo1", 1).is_err(),
                "{pointer}"
            );
        }
        let mut extra: Value = serde_json::from_str(xray.expose()).unwrap();
        extra["outbounds"][0]["streamSettings"]["sockopt"] = json!({"interface":"eth0"});
        assert!(linux_tun(Engine::Xray, &extra.to_string(), "bydlo1", 1).is_err());
    }
}
