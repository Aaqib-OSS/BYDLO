use super::*;

#[test]
fn managed_resources_are_separate_from_user_files() {
    let windows = settings(Strategy::GeneralAlt)
        .plan(Platform::Windows)
        .unwrap();
    assert_eq!(windows.executable(), r"bin\winws.exe");
    let files = windows.resources();
    assert!(files.contains(r"bin\stun.bin"));
    assert!(files.contains(r"lists\list-general.txt"));
    assert!(!files.iter().any(|file| file.ends_with("-user.txt")));
    let linux = settings(Strategy::NativeSplit)
        .plan(Platform::Linux)
        .unwrap();
    assert_eq!(linux.executable(), "nfqws");
    assert!(linux.resources().is_empty());
}

fn settings(strategy: Strategy) -> Settings {
    Settings {
        strategy,
        game_filter: GameFilter::Tcp,
        include: "Example.org.\r\nexample.org # duplicate\n".into(),
        exclude: "private.example".into(),
    }
}

#[test]
fn flowseal_preserves_profiles_and_resources() {
    for &strategy in Platform::Windows.strategies() {
        let s = settings(strategy);
        let plan = s.plan(Platform::Windows).unwrap();
        assert_eq!(
            plan.args[0],
            "--wf-tcp=80,443,2053,2083,2087,2096,8443,1024-65535"
        );
        assert_eq!(plan.args[1], "--wf-udp=443,19294-19344,50000-50100,12");
        assert_eq!(plan.args.iter().filter(|a| *a == "--new").count(), 8);
        assert!(plan.args.iter().all(|a| a.starts_with("--")
            && !a.contains(['%', '"', '^', '&', '|', '/'])
            && !a.contains("..")));
        assert!(
            plan.args
                .contains(&r"--dpi-desync-fake-quic=bin\quic_initial_www_google_com.bin".into())
        );
        assert!(
            plan.args.contains(
                &if strategy == Strategy::General {
                    "--dpi-desync=multisplit"
                } else {
                    "--dpi-desync=fake,fakedsplit"
                }
                .into()
            )
        );
        assert!(plan.nft.is_none());
        for (file, _) in plan.lists() {
            assert!(plan.args.iter().any(|a| a.ends_with(file)));
        }
        assert!(matches!(s.plan(Platform::Linux), Err(Error::Platform)));
    }
}

#[test]
fn linux_rules_and_profiles_agree() {
    for &strategy in Platform::Linux.strategies() {
        for (game, tcp, udp) in [
            (GameFilter::Off, "80,443", "443"),
            (GameFilter::Tcp, "80,443,1024-65535", "443"),
            (GameFilter::Udp, "80,443", "443,1024-65535"),
            (GameFilter::All, "80,443,1024-65535", "443,1024-65535"),
        ] {
            let mut s = settings(strategy);
            s.game_filter = game;
            assert!(matches!(s.plan(Platform::Windows), Err(Error::Platform)));
            let plan = s.plan(Platform::Linux).unwrap();
            let nft = plan.nft.as_ref().unwrap();
            assert!(nft.create.starts_with("create table inet bydlo_zapret\n"));
            assert!(nft.create.contains("meta mark & 0x40000000 != 0 return"));
            assert_eq!(nft.remove, "delete table inet bydlo_zapret\n");
            assert_eq!(
                &plan.args[..2],
                ["--qnum=21770", "--dpi-desync-fwmark=0x40000000"]
            );
            let profiles: Vec<_> = plan.args.split(|a| a == "--new").collect();
            assert_eq!(profiles.len(), 2);
            for (p, proto, ports) in [(profiles[0], "tcp", tcp), (profiles[1], "udp", udp)] {
                assert!(p.contains(&format!("--filter-{proto}={ports}")));
                assert!(nft.create.contains(&format!(
                    "{proto} dport {{ {ports} }} queue num 21770 bypass"
                )));
                for (file, _) in plan.lists() {
                    assert!(p.iter().any(|a| a.ends_with(file)));
                }
            }
            assert!(
                profiles[0].contains(
                    &if strategy == Strategy::NativeSplit {
                        "--dpi-desync=multisplit"
                    } else {
                        "--dpi-desync=multidisorder"
                    }
                    .into()
                )
            );
            assert!(profiles[1].contains(&"--filter-l7=quic".into()));
        }
    }
    assert!(
        domains(include_str!("default-hosts.txt"))
            .unwrap()
            .contains("youtube.com\n")
    );
}

#[test]
fn lists_are_data_only() {
    let mut s = settings(Strategy::General);
    let p = s.plan(Platform::Windows).unwrap();
    assert_eq!(p.lists().next().unwrap().1, "example.org\n");
    assert_eq!(p.lists().nth(1).unwrap().1, "private.example\n");
    assert!(!format!("{s:?}{p:?}").contains("private.example"));
    for bad in [
        "127.0.0.1",
        "--debug=1",
        "../foo.txt",
        "*.test",
        "x..com",
        "a-.com",
        "a.b\0",
        "example.org & calc",
        "https://example.org",
    ] {
        s.include = format!("# comment\n{bad}");
        assert_eq!(s.plan(Platform::Windows).unwrap_err(), Error::Domain(2));
    }
    s.exclude = "a".repeat(256 * 1024 + 1);
    s.include.clear();
    assert_eq!(s.plan(Platform::Windows).unwrap_err(), Error::Size);
    assert!(serde_json::from_str::<Settings>(r#"{"strategy":"general","game_filter":"off","include":"","exclude":"","args":["--debug"]}"#).is_err());
}
