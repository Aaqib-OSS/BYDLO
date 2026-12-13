use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use bydlo_core::{
    import::{ImportError as E, parse_link, parse_qr_text, parse_subscription},
    profile::{Credentials, Protocol},
};
use proptest::prelude::*;

const ID: &str = "12345678-1234-4123-8123-123456789abc";

fn examples(port: u16) -> Vec<String> {
    let vmess = serde_json::json!({"add":"example.com","port":port.to_string(),"id":ID,"net":"ws","tls":"tls","aid":0});
    vec![
        format!(
            "vless://{ID}@example.com:{port}?security=reality&type=tcp&pbk=fake-key#Hello%20world"
        ),
        format!("vmess://{}", STANDARD.encode(vmess.to_string())),
        format!("trojan://p%40ss@example.com:{port}?sni=example.net"),
        format!(
            "ss://{}@example.com:{port}",
            URL_SAFE_NO_PAD.encode("aes-256-gcm:p:ss")
        ),
        format!("hysteria2://pass@example.com:{port}?obfs-password=fake-key"),
        format!("hy2://pass@example.com:{port}"),
        format!("tuic://{ID}:p%3Ass@example.com:{port}"),
    ]
}

#[test]
fn profiles_and_credentials() -> Result<(), E> {
    let result = parse_subscription(&examples(443).join("\r\n"))?;
    assert!(result.skipped.is_empty());
    let parsed = result.profiles;
    let snapshot = parsed
        .iter()
        .map(|p| format!("{:?}", p.profile))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        snapshot,
        include_str!("profiles.snap").trim().replace("\r\n", "\n")
    );
    for p in &parsed[..2] {
        let Credentials::Uuid(id) = &p.credentials else {
            panic!()
        };
        assert_eq!(id.expose().to_string(), ID);
    }
    assert_eq!(parsed[0].options.expose()[0].1, "fake-key");
    for (p, expected) in parsed[2..6].iter().zip(["p@ss", "p:ss", "pass", "pass"]) {
        let Credentials::Password(pw) = &p.credentials else {
            panic!()
        };
        assert_eq!(pw.expose(), expected);
    }
    let Credentials::Tuic { uuid, password } = &parsed[6].credentials else {
        panic!()
    };
    assert_eq!(uuid.expose().to_string(), ID);
    assert_eq!(password.expose(), "p:ss");
    Ok(())
}

#[test]
fn shadowsocks_variants() -> Result<(), E> {
    let legacy = STANDARD.encode("aes-128-gcm:a@b@example.net:1234");
    for input in [
        format!("ss://{legacy}#test"),
        "ss://aes-128-gcm:a%40b@example.net:1234/?plugin=test".to_owned(),
    ] {
        let p = parse_link(&input)?;
        assert_eq!(p.profile.host, "example.net");
        let Credentials::Password(pw) = p.credentials else {
            panic!()
        };
        assert_eq!(pw.expose(), "a@b");
    }
    Ok(())
}

#[test]
fn invalid_inputs() {
    assert!(matches!(parse_subscription(" \n"), Err(E::Empty)));
    assert!(matches!(parse_qr_text(""), Err(E::Empty)));
    assert!(matches!(
        parse_link("other://example.net"),
        Err(E::UnknownScheme)
    ));
    assert!(matches!(parse_subscription("!bad!"), Err(E::Base64)));
    assert!(matches!(parse_link("vmess://!"), Err(E::Base64)));
    assert!(matches!(parse_link("vmess://e30="), Err(E::Endpoint)));
    for bad in [
        "",
        "vless://wrong@example.com:443",
        "ss://bad!@example.net:1",
        "trojan://@example.com:1",
        "tuic://wrong:pw@example.net:1",
        "hy2://bad%2@example.net:1",
        "trojan://pw@example.net:0",
        "hy2://pw@example.net:65536",
        "hy2://pw@:1",
        "vmess://eA==",
        "trojan://pw@example.net",
    ] {
        assert!(parse_link(bad).is_err());
    }
    assert!(matches!(
        parse_subscription(&STANDARD.encode(" \r\n")),
        Err(E::Empty)
    ));
    let Err(error) = parse_subscription("\n\nvless://fake-secret@example.net:80\nvmess://!") else {
        panic!()
    };
    assert!(matches!(&error, E::Line { number: 3, source } if **source == E::Credentials));
    assert!(!format!("{error} {error:?}").contains("fake-secret"));
}

#[test]
fn utf8_bom_preserves_first_profile_and_line_numbers() -> Result<(), E> {
    assert!(matches!(parse_subscription("\u{feff}"), Err(E::Empty)));
    assert!(matches!(
        parse_subscription(&STANDARD.encode("\u{feff}\r\n")),
        Err(E::Empty)
    ));
    let link = "\u{feff}hy2://ok@example.net:443#A\u{feff}B";
    assert_eq!(
        parse_link(link)?.profile.name.as_deref(),
        Some("A\u{feff}B")
    );
    let plain = format!("{link}\r\n\r\nbroken\r\ntrojan://ok@example.com:80");
    for body in [
        plain.clone(),
        STANDARD.encode(&plain),
        format!("\u{feff}{}", STANDARD.encode(&plain)),
    ] {
        for result in [parse_subscription(&body)?, parse_qr_text(&body)?] {
            assert_eq!(result.profiles.len(), 2);
            assert_eq!(result.profiles[0].profile.port.get(), 443);
            assert_eq!(result.skipped.len(), 1);
            assert_eq!(result.skipped[0].number, 3);
        }
    }
    Ok(())
}

#[test]
fn mixed_subscription_keeps_valid_links_and_reports_decoded_positions() -> Result<(), E> {
    let plain = "hy2://ok@example.net:443\r\nwireguard://fake-secret@example.net:1\r\n\r\nvmess://eA==\r\nbroken\r\ntrojan://ok@example.com:80";
    for body in [plain.to_owned(), STANDARD.encode(plain)] {
        for result in [parse_subscription(&body)?, parse_qr_text(&body)?] {
            let ports: Vec<_> = result
                .profiles
                .iter()
                .map(|p| p.profile.port.get())
                .collect();
            assert_eq!(ports, [443, 80]);
            assert!(!format!("{:?}", result.skipped).contains("fake-secret"));
            let errors: Vec<_> = result
                .skipped
                .into_iter()
                .map(|s| (s.number, s.error))
                .collect();
            assert_eq!(errors, [(2, E::UnknownScheme), (4, E::Json), (5, E::Link)]);
        }
    }
    Ok(())
}

#[test]
fn unsupported_subscription_reports_first_nonblank_line() {
    let body = "\nwireguard://example.com\nother://example.net";
    for result in [
        parse_subscription(body),
        parse_qr_text(&STANDARD.encode(body)),
    ] {
        assert!(
            matches!(result, Err(E::Line { number: 2, source }) if *source == E::UnknownScheme)
        );
    }
}

proptest! {
    #[test]
    fn subscription_and_qr_round_trip(port in 1u16..=65535, index in 0usize..7) {
        let links=examples(port);
        let link=&links[index];
        let Ok(p)=parse_link(link) else{return Err(TestCaseError::fail("link rejected"))};
        prop_assert_eq!(p.profile.port.get(),port);
        prop_assert!(matches!((&p.profile.protocol,index),
            (Protocol::Vless,0)|(Protocol::Vmess{..},1)|(Protocol::Trojan,2)|(Protocol::Shadowsocks{..},3)|(Protocol::Hysteria2,4|5)|(Protocol::Tuic,6)), "wrong protocol");
        for body in [link.clone(),STANDARD.encode(link),URL_SAFE_NO_PAD.encode(link)]{
            for result in [parse_subscription(&body),parse_qr_text(&body)]{
                let Ok(values)=result else{return Err(TestCaseError::fail("body rejected"))};
                prop_assert!(values.skipped.is_empty());
                prop_assert_eq!(values.profiles.len(),1);
                prop_assert_eq!(&values.profiles[0].profile,&p.profile);
            }
        }
    }

    #[test]
    fn skipped_positions_include_blank_lines(blanks in 0usize..32, port in 1u16..=65535) {
        let body = format!("{}wireguard://example.net\nhy2://ok@example.com:{port}\ninvalid", "\n".repeat(blanks));
        let Ok(result) = parse_subscription(&body) else { return Err(TestCaseError::fail("valid link lost")) };
        prop_assert_eq!(result.profiles.len(), 1);
        prop_assert_eq!(result.profiles[0].profile.port.get(), port);
        let numbers: Vec<_> = result.skipped.iter().map(|line| line.number).collect();
        prop_assert_eq!(numbers, [blanks + 1, blanks + 3]);
    }

    #[test]
    fn malformed_text_is_safe(text in ".{0,128}"){
        for prefix in ["vless","vmess","trojan","ss","hy2","hysteria2","tuic"]{
            let _=parse_link(&format!("{prefix}://{text}"));
        }
        let _=parse_subscription(&text);
        let _=parse_qr_text(&text);
    }
}

#[test]
fn wrapped_subscription_preserves_order() -> Result<(), E> {
    let body = examples(443).join("\r\n\r\n");
    let encoded = STANDARD.encode(&body);
    let wrapped = format!("{}\r\n{}", &encoded[..64], &encoded[64..]);
    let profiles = |text: &str| {
        parse_qr_text(text).map(|items| {
            items
                .profiles
                .into_iter()
                .map(|p| p.profile)
                .collect::<Vec<_>>()
        })
    };
    assert_eq!(profiles(&wrapped)?, profiles(&body)?);
    Ok(())
}
