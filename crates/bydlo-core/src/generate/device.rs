//! Reconstruct the privileged sing-box document from a closed subset of our generator.
//! Never forward the caller's JSON text (including duplicate fields) to the child.
use super::*;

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
        && o["server"].as_str().is_some_and(|s| {
            !s.is_empty()
                && s.len() <= 253
                && s.chars().all(|c| c.is_alphanumeric() || ".:-_".contains(c))
        })
        && o["server_port"]
            .as_u64()
            .is_some_and(|p| (1..=65535).contains(&p))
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

/// A random session id, never a caller-selected interface or route.
pub fn windows_tun(input: &str, session: u64) -> Result<Secret<String>> {
    let supplied: Value = serde_json::from_str(input).map_err(|_| Error::Option)?;
    let proxy = &supplied["outbounds"][0];
    if !valid_outbound(proxy) {
        return Err(Error::Option);
    }
    for routing in [Routing::All, Routing::EXCEPT_RUSSIAN] {
        let mut doc = base(Engine::SingBox, Mode::Tun, routing)?;
        doc["outbounds"]
            .as_array_mut()
            .ok_or(Error::Schema)?
            .insert(0, proxy.clone());
        if supplied != doc {
            continue;
        }
        let tun = &mut doc["inbounds"][0];
        tun["interface_name"] = json!(format!("BYDLO-{session:016x}"));
        tun["auto_route"] = json!(true);
        tun["dns_mode"] = json!("native");
        doc["route"]["auto_detect_interface"] = json!(true);
        return Ok(Secret::new(doc.to_string()));
    }
    Err(Error::Option)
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
}
