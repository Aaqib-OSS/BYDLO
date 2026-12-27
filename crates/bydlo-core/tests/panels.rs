//! Every kind of link that panels write is either imported or known to be missing (#1051).
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bydlo_core::{
    engine::Engine,
    generate::{Mode, Routing, generate},
    import::parse_subscription,
};

/// The state and the link of every line.
fn links() -> Vec<(&'static str, String)> {
    include_str!("panel-links.txt")
        .lines()
        .filter_map(|line| line.split_once(' '))
        .filter(|(state, _)| *state != "#")
        .map(|(state, link)| {
            let link = if link.starts_with('{') {
                format!("vmess://{}", STANDARD.encode(link))
            } else {
                link.to_owned()
            };
            (state, link)
        })
        .collect()
}

#[test]
fn links_of_panels_work_or_have_an_issue() {
    let mut wrong = Vec::new();
    for (state, link) in links() {
        let expected = !state.starts_with('#');
        let result = parse_subscription(&link);
        let works = result.as_ref().is_ok_and(|list| {
            list.profiles.iter().any(|profile| {
                Engine::ALL.into_iter().any(|engine| {
                    let port = Mode::Proxy(1080.try_into().unwrap());
                    generate(engine, profile, port, Routing::All).is_ok()
                        && generate(engine, profile, Mode::Tun, Routing::All).is_ok()
                })
            })
        });
        if works != expected {
            let error = result.err().map(|e| format!("{e:?}"));
            wrong.push(format!("{state} but works={works} {error:?}: {link}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Nothing disappears silently: every server of a subscription is imported or counted as skipped.
#[test]
fn a_subscription_accounts_for_every_server() {
    let links = links();
    let known = links.iter().filter(|(s, _)| s.starts_with('#')).count();
    let text: Vec<_> = links.iter().map(|(_, link)| link.as_str()).collect();
    let text = text.join("\r\n");
    for body in [text.clone(), STANDARD.encode(&text)] {
        let list = parse_subscription(&body).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(list.skipped.len(), known);
        let expected: Vec<_> = links
            .iter()
            .enumerate()
            .filter(|(_, pair)| pair.0.starts_with('#'))
            .map(|(i, _)| i + 1)
            .collect();
        assert_eq!(
            list.skipped
                .iter()
                .map(|row| row.number)
                .collect::<Vec<_>>(),
            expected
        );
        for profile in &list.profiles {
            assert!(Engine::ALL.into_iter().any(|e| {
                generate(
                    e,
                    profile,
                    Mode::Proxy(1080.try_into().unwrap()),
                    Routing::All,
                )
                .is_ok()
            }));
        }
        assert_eq!(list.profiles.len(), links.len() - known);
        assert!(list.profiles.iter().all(|p| p.profile.name.is_some()));
    }
}
