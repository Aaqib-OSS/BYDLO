use super::*;
use crate::import::parse_link;

const CHEAP: Cost = Cost {
    memory_kib: 64,
    iterations: 1,
    lanes: 1,
};
const PASSWORD: &str = "correct horse battery";
const SECRET: &str = "s3cret-trojan-password";

fn password(text: &str) -> Secret<String> {
    Secret::new(text.into())
}

fn contents() -> Contents {
    let links = [
        format!("trojan://{SECRET}@example.org:443#Home"),
        "vless://12345678-1234-4123-8123-123456789abc@vpn.example.net:443?security=reality&pbk=key&sid=ab#Work".into(),
        "socks://example.org:1080".into(),
    ];
    Contents {
        profiles: links.iter().map(|l| parse_link(l).unwrap()).collect(),
        appearance: Some(Appearance {
            theme: "dark".into(),
            accent: "#336699".into(),
            tinted: true,
        }),
    }
}

fn sealed() -> Vec<u8> {
    seal(
        &contents(),
        &password(PASSWORD),
        CHEAP,
        [7; SALT],
        [9; NONCE],
    )
    .unwrap()
}

#[test]
fn round_trip_keeps_profiles_secrets_and_appearance() {
    let bytes = sealed();
    assert!(bytes.starts_with(MAGIC));
    let opened = open(&bytes, &password(PASSWORD)).unwrap();
    let original = contents();
    assert!(opened.profiles == original.profiles);
    assert_eq!(opened.appearance, original.appearance);
    // Nothing secret is readable in the file itself.
    let text = String::from_utf8_lossy(&bytes);
    for leak in [SECRET, PASSWORD, "example.org", "Home", "12345678"] {
        assert!(!text.contains(leak), "{leak} leaked");
    }
}

#[test]
fn preview_has_names_and_protocols_only() {
    let preview = open(&sealed(), &password(PASSWORD)).unwrap().preview();
    assert_eq!(
        preview.profiles,
        [
            ("Home".to_owned(), "Trojan"),
            ("Work".to_owned(), "VLESS"),
            ("example.org".to_owned(), "SOCKS")
        ]
    );
    assert!(preview.appearance);
    assert!(!format!("{preview:?}").contains(SECRET));
}

#[test]
fn wrong_password_and_damage_are_rejected_without_details() {
    let bytes = sealed();
    let wrong = open(&bytes, &password("another password"));
    assert_eq!(wrong.as_ref().err(), Some(&Error::Password));
    // Every byte of the header and body is authenticated.
    for index in [MAGIC.len() + 1, HEADER - 1, HEADER, bytes.len() - 1] {
        let mut broken = bytes.clone();
        broken[index] ^= 1;
        assert!(open(&broken, &password(PASSWORD)).is_err(), "byte {index}");
    }
    for cut in [0, MAGIC.len(), HEADER - 5, HEADER, bytes.len() - 1] {
        assert!(
            open(&bytes[..cut], &password(PASSWORD)).is_err(),
            "cut {cut}"
        );
    }
    assert_eq!(check(b"vless://x").err(), Some(Error::NotTransfer));
    for error in [Error::Password, Error::Damaged] {
        let text = error.to_string();
        assert!(!text.contains(PASSWORD) && !text.contains(SECRET));
    }
}

#[test]
fn future_versions_and_costly_parameters_are_refused() {
    let mut future = sealed();
    future[MAGIC.len()] = FORMAT + 1;
    assert_eq!(check(&future).err(), Some(Error::Future));
    for (offset, value) in [
        (0, MAX_MEMORY_KIB + 1),
        (4, MAX_ITERATIONS + 1),
        (8, 0),
        (8, MAX_LANES + 1),
    ] {
        let mut costly = sealed();
        let at = MAGIC.len() + 1 + offset;
        costly[at..at + 4].copy_from_slice(&value.to_le_bytes());
        assert_eq!(check(&costly).err(), Some(Error::Params));
    }
    let huge = vec![0; IMPORT_BYTES + 1];
    assert_eq!(check(&huge).err(), Some(Error::TooLarge));
}

#[test]
fn short_passwords_are_refused_on_export() {
    assert_eq!(
        seal(
            &contents(),
            &password("1234567"),
            CHEAP,
            [0; SALT],
            [0; NONCE]
        )
        .err(),
        Some(Error::WeakPassword)
    );
}

/// A file with unknown fields, `null` or an inconsistent profile is damaged, not partially imported.
#[test]
fn strict_body_rejects_unknown_fields_and_nulls() {
    let reseal = |json: &str| {
        let aad = header(CHEAP, &[1; SALT], &[2; NONCE]);
        let sealed = cipher(&password(PASSWORD), CHEAP, &[1; SALT])
            .unwrap()
            .encrypt(
                (&[2u8; NONCE]).into(),
                Payload {
                    msg: json.as_bytes(),
                    aad: &aad,
                },
            )
            .unwrap();
        open(&[aad, sealed].concat(), &password(PASSWORD))
    };
    assert!(reseal(r#"{"version":1,"profiles":[]}"#).is_ok());
    assert_eq!(
        reseal(r#"{"version":2,"profiles":[]}"#).err(),
        Some(Error::Future)
    );
    for json in [
        r#"{"version":1,"profiles":[],"extra":1}"#,
        r#"{"version":1,"profiles":null}"#,
        r#"{"version":1,"profiles":[],"appearance":{"theme":"neon","accent":"iris","tinted":false}}"#,
        r#"{"version":1,"profiles":[{"profile":{"name":null,"host":"bad host","port":1,"protocol":"Socks","transport":null,"security":null,"server_name":null},"credentials":"anonymous","options":[]}]}"#,
        r#"{"version":1,"profiles":[{"profile":{"name":null,"host":"example.org","port":1,"protocol":"OpenVpn","transport":null,"security":null,"server_name":null},"credentials":{"open_vpn":"script-security 2"},"options":[]}]}"#,
    ] {
        assert_eq!(reseal(json).err(), Some(Error::Damaged), "{json}");
    }
}
