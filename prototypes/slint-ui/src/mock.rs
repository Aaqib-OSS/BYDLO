//! Mock connection state machine and data. No processes, no network.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel};

use crate::{AppWindow, ConnState, Mock, Server};

pub fn sample_servers() -> Vec<Server> {
    let s = |name: &str, protocol: &str, host: &str, latency: &str| Server {
        name: name.into(),
        protocol: protocol.into(),
        host: host.into(),
        latency: latency.into(),
    };
    vec![
        s("Амстердам", "VLESS REALITY", "ams.example.net", "48 ms"),
        s("Франкфурт", "Hysteria 2", "fra.example.net", "61 ms"),
        s("Хельсинки", "AmneziaWG", "hel.example.net", "37 ms"),
        s("Домашний сервер", "OpenVPN", "home.example.org", "12 ms"),
        s("Резерв", "Shadowsocks", "203.0.113.10", "—"),
    ]
}

pub fn select_language(lang: &str) {
    // English is the source language; anything else that is bundled is selected by its code.
    let _ = slint::select_bundled_translation(if lang == "en" { "" } else { lang });
}

/// Supported schemes of the prototype's import field (real parsing is issue #545).
fn parse_link(link: &str) -> Option<Server> {
    let link = link.trim();
    let (scheme, rest) = link.split_once("://")?;
    let protocol = match scheme.to_ascii_lowercase().as_str() {
        "vless" => "VLESS",
        "vmess" => "VMess",
        "trojan" => "Trojan",
        "ss" => "Shadowsocks",
        "hy2" | "hysteria2" => "Hysteria 2",
        "tuic" => "TUIC",
        "https" => "Subscription",
        _ => return None,
    };
    let (body, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let authority = body.split(['/', '?']).next().unwrap_or_default();
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = host_port.rsplit_once(':').map_or(host_port, |(h, _)| h);
    if host.is_empty() {
        return None;
    }
    let name = if fragment.is_empty() {
        host.to_owned()
    } else {
        fragment.replace("%20", " ")
    };
    Some(Server {
        name: name.into(),
        protocol: protocol.into(),
        host: host.into(),
        latency: "—".into(),
    })
}

pub fn install(window: &AppWindow, lang: &str) {
    select_language(lang);
    let mock = window.global::<Mock>();
    mock.set_language(if lang == "en" { 1 } else { 0 });

    let servers = Rc::new(VecModel::from(sample_servers()));
    mock.set_servers(ModelRc::from(servers.clone()));

    mock.on_set_language(|i| select_language(if i == 1 { "en" } else { "ru" }));
    mock.on_quit(|| {
        let _ = slint::quit_event_loop();
    });

    let weak = window.as_weak();
    mock.on_select_server(move |i| {
        if let Some(w) = weak.upgrade() {
            w.global::<Mock>().set_selected(i);
        }
    });

    let weak = window.as_weak();
    let list = servers.clone();
    mock.on_import_link(move |text| {
        let Some(w) = weak.upgrade() else { return };
        let m = w.global::<Mock>();
        match parse_link(&text) {
            None => m.set_import_error(1),
            Some(server)
                if list
                    .iter()
                    .any(|s| s.host == server.host && s.protocol == server.protocol) =>
            {
                m.set_import_error(2)
            }
            Some(server) => {
                list.push(server);
                m.set_selected(list.row_count() as i32 - 1);
                m.set_import_text(SharedString::new());
                m.set_import_error(0);
            }
        }
    });

    let weak = window.as_weak();
    let network = bydlo_runtime::network::Client::new(bydlo_runtime::network::MockTransport);
    let install_timer = Rc::new(Timer::default());
    let network = std::cell::RefCell::new(network);
    mock.on_install_tg(move || {
        use bydlo_runtime::network::{Purpose, Trigger};
        let Some(w) = weak.upgrade() else { return };
        let mut client = network.borrow_mut();
        if client
            .request(
                Trigger::User(Purpose::Component),
                &Default::default(),
                "https://components.example.org/tg",
            )
            .is_err()
        {
            return;
        }
        let rows = client
            .journal()
            .iter()
            .rev()
            .map(|request| {
                let time = request
                    .time
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                SharedString::from(format!(
                    "{:02}:{:02}:{:02} UTC · {}",
                    time / 3600 % 24,
                    time / 60 % 60,
                    time % 60,
                    request.host
                ))
            })
            .collect::<Vec<_>>();
        w.global::<Mock>()
            .set_request_log(ModelRc::new(VecModel::from(rows)));
        w.global::<Mock>().set_tg_installing(true);
        let weak = weak.clone();
        install_timer.start(
            TimerMode::SingleShot,
            Duration::from_millis(1500),
            move || {
                if let Some(w) = weak.upgrade() {
                    let m = w.global::<Mock>();
                    m.set_tg_installing(false);
                    m.set_tg_installed(true);
                }
            },
        );
    });

    let weak = window.as_weak();
    let step = Rc::new(Timer::default());
    let ticker = Rc::new(Timer::default());
    let seconds = Rc::new(Cell::new(0u64));
    mock.on_toggle_connection(move || {
        let Some(w) = weak.upgrade() else { return };
        let m = w.global::<Mock>();
        let (next, final_state) = match m.get_state() {
            ConnState::Disconnected => (ConnState::Connecting, ConnState::Connected),
            ConnState::Connected => (ConnState::Disconnecting, ConnState::Disconnected),
            _ => return,
        };
        m.set_state(next);
        let weak = weak.clone();
        let ticker = ticker.clone();
        let seconds = seconds.clone();
        step.start(
            TimerMode::SingleShot,
            Duration::from_millis(1200),
            move || {
                let Some(w) = weak.upgrade() else { return };
                let m = w.global::<Mock>();
                m.set_state(final_state);
                if final_state == ConnState::Connected {
                    seconds.set(0);
                    let weak = weak.clone();
                    let seconds = seconds.clone();
                    ticker.start(TimerMode::Repeated, Duration::from_secs(1), move || {
                        let Some(w) = weak.upgrade() else { return };
                        let t = seconds.get() + 1;
                        seconds.set(t);
                        let m = w.global::<Mock>();
                        m.set_elapsed(
                            format!("{:02}:{:02}:{:02}", t / 3600, t / 60 % 60, t % 60).into(),
                        );
                        // Deterministic fake traffic.
                        m.set_down(format!("{:.1} MB/s", 1.0 + (t * 37 % 50) as f64 / 10.0).into());
                        m.set_up(format!("{} KB/s", 80 + t * 53 % 300).into());
                    });
                } else {
                    ticker.stop();
                    m.set_elapsed("00:00:00".into());
                    m.set_down("0 KB/s".into());
                    m.set_up("0 KB/s".into());
                }
            },
        );
    });
}

#[cfg(test)]
mod tests {
    use super::parse_link;

    #[test]
    fn parses_supported_links_without_keeping_credentials_in_the_name() {
        let s =
            parse_link("vless://uuid-secret@example.com:443?security=reality#My%20server").unwrap();
        assert_eq!(s.protocol, "VLESS");
        assert_eq!(s.host, "example.com");
        assert_eq!(s.name, "My server");
        let s = parse_link("ss://cGFzcw@198.51.100.7:8388").unwrap();
        assert_eq!(s.name, "198.51.100.7");
        assert!(!s.name.contains("cGFzcw"));
    }

    #[test]
    fn rejects_unsupported_input() {
        for bad in ["", "hello", "ftp://x", "vless://", "vless://@:443"] {
            assert!(parse_link(bad).is_none(), "{bad:?}");
        }
    }
}
