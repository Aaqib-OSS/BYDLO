use base64::{Engine as _, engine::general_purpose::STANDARD};
use bydlo_core::{
    config_import::{Engine, custom_json},
    generate::{Error, Mode, Routing, generate, wireguard},
    import::{parse_link, parse_qr_image},
    tunnel_import,
};
use proptest::prelude::*;

#[test]
fn configurations() {
    let id = "12345678-1234-4123-8123-123456789abc";
    let vm = STANDARD.encode(format!(
        r#"{{"id":"{id}","add":"example.org","port":443,"net":"ws","path":"/path","tls":"tls"}}"#
    ));
    let proxy = Mode::Proxy(1080.try_into().unwrap());
    let mut snapshot = Vec::new();
    for link in [
        format!(
            "vless://{id}@example.org:443?security=reality&pbk=sample&sid=abcd&sni=example.net"
        ),
        format!("vmess://{vm}"),
        "trojan://fake@example.org:443".into(),
        "ss://aes-256-gcm:fake@example.org:443".into(),
        "socks://example.org:1080".into(),
        "https://user:fake@example.org:443".into(),
        "http://example.org:8080".into(),
        "hy2://fake@example.org:443".into(),
        format!("tuic://{id}:fake@example.org:443"),
    ] {
        let input = parse_link(&link).unwrap();
        for engine in [Engine::SingBox, Engine::Xray] {
            let result = generate(engine, &input, proxy, Routing::All);
            if matches!(engine, Engine::Xray)
                && (link.starts_with("hy2:") || link.starts_with("tuic:"))
            {
                assert!(matches!(result, Err(Error::Protocol)));
                continue;
            }
            let output = result.unwrap();
            custom_json(engine, output.expose()).unwrap();
            assert_eq!(
                output.expose(),
                generate(engine, &input, proxy, Routing::All)
                    .unwrap()
                    .expose()
            );
            snapshot.push(output.expose().clone());
            if link.starts_with("trojan:") {
                snapshot.push(
                    generate(
                        engine,
                        &input,
                        Mode::Tun,
                        Routing::ExceptRussian(&["ru", "example.org"]),
                    )
                    .unwrap()
                    .expose()
                    .clone(),
                );
                assert!(matches!(
                    generate(engine, &input, proxy, Routing::ExceptRussian(&[])),
                    Err(Error::Rules)
                ));
            }
        }
    }
    let key = STANDARD.encode([1; 32]);
    let wg=tunnel_import::wireguard(&format!("[Interface]\nPrivateKey={key}\nAddress=10.0.0.2/32\n[Peer]\nPublicKey={key}\nAllowedIPs=0.0.0.0/0\nEndpoint=example.org:51820")).unwrap();
    snapshot.push(
        wireguard(&wg, proxy, Routing::All)
            .unwrap()
            .expose()
            .clone(),
    );
    assert_eq!(
        snapshot.join("\n"),
        include_str!("configs.snap")
            .lines()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn qr_image() {
    let qr = qrcode::QrCode::new("trojan://fake@example.org:443").unwrap();
    let size = (qr.width() + 8) * 6;
    let img = image::GrayImage::from_fn(size as u32, size as u32, |x, y| {
        let (x, y) = (x as usize / 6, y as usize / 6);
        let inside = 4..qr.width() + 4;
        image::Luma([
            if inside.contains(&x)
                && inside.contains(&y)
                && qr[(x - 4, y - 4)] == qrcode::Color::Dark
            {
                0
            } else {
                255
            },
        ])
    });
    for fmt in [image::ImageFormat::Png, image::ImageFormat::Jpeg] {
        let mut bytes = std::io::Cursor::new(Vec::new());
        img.write_to(&mut bytes, fmt).unwrap();
        let sub = parse_qr_image(bytes.get_ref()).unwrap();
        assert_eq!(sub.profiles[0].profile.host, "example.org");
    }
    assert!(parse_qr_image(b"fake").is_err());
}
proptest! {
    #[test]
    fn escaped_password_round_trip(password in "[a-zA-Z0-9]{1,60}") {
        let input = parse_link(&format!("trojan://{password}%22%5C@example.org:443")).unwrap();
        for engine in [Engine::SingBox, Engine::Xray] {
            let secret = generate(engine, &input, Mode::Tun, Routing::All).unwrap();
            let doc: serde_json::Value = serde_json::from_str(secret.expose()).unwrap();
            let out = &doc["outbounds"][0];
            let actual = match engine {
                Engine::SingBox => &out["password"],
                Engine::Xray => &out["settings"]["servers"][0]["password"],
            };
            prop_assert_eq!(actual.as_str().unwrap(), format!("{password}\"\\"));
        }
    }
}

#[test]
fn no_silent_downgrade_or_disclosure() {
    assert!(parse_link("https://example.org:443?security=none").is_err());
    let input =
        parse_link("https://user:fake-secret@example.org:443?unsupported=private-option").unwrap();
    assert!(!format!("{:?}", input.profile).contains("fake-secret"));
    for engine in [Engine::SingBox, Engine::Xray] {
        assert!(matches!(
            generate(engine, &input, Mode::Tun, Routing::All),
            Err(Error::Option)
        ));
    }
}

#[test]
fn wg_uri() {
    let key = STANDARD.encode([1; 32]);
    let link = format!("wireguard://{key}@example.org:51820?address=10.0.0.2%2F32&publickey={key}");
    let wg = tunnel_import::wireguard_link(&link).unwrap();
    assert_eq!(wg.peers[0].allowed_ips, ["0.0.0.0/0", "::/0"]);
    assert!(tunnel_import::wireguard_link(&(link + "&dns=8.8.8.8%0AOther=x")).is_err());
}
