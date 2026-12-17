use super::*;
use crate::network::ComponentResponse;
use std::io::Write;
use url::Url;

fn zip(files: &[(&str, &str)]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in files {
        writer
            .start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(data.as_bytes()).unwrap();
    }
    writer.finish().unwrap().into_inner()
}
fn fixture(bytes: &[u8]) -> Package {
    let mut c = Package::for_target(Id::Xray, "windows-x86_64".into()).unwrap();
    c.asset.sha256 = sha256_hex(bytes);
    c.asset.size = bytes.len() as u64;
    c
}
#[test]
fn offline_install_update_and_remove_are_scoped() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let bundle = tmp.path().join("bundle");
    fs::create_dir_all(bundle.join("components")).unwrap();
    let bytes = zip(&[("xray.exe", "old"), ("../escape", "bad"), ("a.cmd", "bad")]);
    let component = fixture(&bytes);
    assert!(matches!(
        component.resolve(&data, None),
        Err(Error::Missing)
    ));
    fs::write(bundle.join("components").join(component.filename()), &bytes).unwrap();
    let binary = component.install_offline(&data, &bundle).unwrap();
    assert_eq!(fs::read(binary.path()).unwrap(), b"old");
    assert!(!binary.path().parent().unwrap().join("a.cmd").exists());
    assert!(
        !binary
            .path()
            .ancestors()
            .nth(2)
            .unwrap()
            .join("escape")
            .exists()
    );
    let new = zip(&[("xray.exe", "new")]);
    let update = fixture(&new);
    let mut tampered = new.clone();
    tampered[0] ^= 1;
    assert!(matches!(
        update.install(&data, &tampered),
        Err(Error::Integrity)
    ));
    assert!(matches!(
        update.install(&data, &new[..10]),
        Err(Error::Integrity)
    ));
    assert_eq!(fs::read(binary.path()).unwrap(), b"old");
    let installed = update.install(&data, &new).unwrap();
    assert_eq!(fs::read(installed.path()).unwrap(), b"new");
    let own = tmp.path().join("own.exe");
    fs::write(&own, b"custom").unwrap();
    assert!(matches!(
        component.resolve(&data, Some(&own)),
        Ok(Binary::Custom(_))
    ));
    component.remove(&data).unwrap();
    assert!(!binary.path().exists() && !installed.path().exists() && own.exists());
}
#[test]
fn invalid_or_missing_executable_never_publishes() {
    let dir = tempfile::tempdir().unwrap();
    for bytes in [
        vec![0; 30],
        zip(&[("../xray.exe", "oops")]),
        zip(&[("xray.exe", "")]),
    ] {
        let c = fixture(&bytes);
        assert!(c.install(dir.path(), &bytes).is_err());
        assert!(!c.directory(dir.path()).unwrap().exists());
    }
}
struct Fake(&'static str, Vec<u8>);
impl Transport for Fake {
    fn component(&mut self, _: &Url) -> Result<ComponentResponse, RequestError> {
        Ok(ComponentResponse::Redirect(Url::parse(self.0).unwrap()))
    }
    fn get(&mut self, url: &Url) -> Result<Vec<u8>, RequestError> {
        assert_eq!(url.host_str(), Some("release-assets.githubusercontent.com"));
        Ok(self.1.clone())
    }
}
#[test]
fn redirect_must_be_https_and_journal_omits_signed_url() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = zip(&[("xray.exe", "test")]);
    let c = fixture(&bytes);
    for url in [
        "https://evil.invalid/",
        "http://release-assets.githubusercontent.com/file",
    ] {
        let mut client = Client::new(Fake(url, vec![]));
        assert!(matches!(
            c.download(dir.path(), &mut client, &Settings::default()),
            Err(Error::Download(RequestError::InvalidUrl))
        ));
    }
    let mut client = Client::new(Fake(
        "https://release-assets.githubusercontent.com/file?secret",
        bytes,
    ));
    c.download(dir.path(), &mut client, &Settings::default())
        .unwrap();
    assert_eq!(client.journal().len(), 2);
    assert!(
        client
            .journal()
            .iter()
            .all(|r| r.purpose == Purpose::Component)
    );
    assert!(!format!("{:?}", client.journal()).contains("secret"));
}
#[test]
fn component_and_proxy_domains_share_one_request_log() {
    use crate::tg_ws::{DOMAINS_URL, domain_source};
    use std::sync::{Arc, Mutex};

    struct FakeDownload(Vec<u8>);
    impl Transport for FakeDownload {
        fn get(&mut self, url: &Url) -> Result<Vec<u8>, RequestError> {
            if url.as_str() == DOMAINS_URL {
                return Ok(b"one.example.net\ntwo.example.net\nthree.example.net".to_vec());
            }
            assert_eq!(url.host_str(), Some("github.com"));
            Ok(self.0.clone())
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let bytes = zip(&[("xray.exe", "test")]);
    let component = fixture(&bytes);
    let client = Client::new(FakeDownload(bytes));
    let log = client.request_log();
    let shared = Arc::new(Mutex::new(client));
    component
        .download(
            dir.path(),
            &mut shared.lock().unwrap(),
            &Settings::default(),
        )
        .unwrap();
    let refresh = domain_source(shared.clone());
    refresh().unwrap();
    let (revision, entries) = log.snapshot_since(0).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].purpose, Purpose::Component);
    assert_eq!(entries[0].host, "github.com");
    assert_eq!(entries[1].purpose, Purpose::ProxyDomains);
    assert_eq!(
        entries[1].host,
        Url::parse(DOMAINS_URL).unwrap().host_str().unwrap()
    );
    assert_eq!(entries, shared.lock().unwrap().journal());
    assert!(log.snapshot_since(revision).is_none());
}

#[test]
fn tar_installs_only_regular_members() {
    for link in [false, true] {
        let mut c = Package::for_target(Id::SingBox, "linux-aarch64".into()).unwrap();
        let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        let mut header = tar::Header::new_gnu();
        header.set_size(4);
        if link {
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_link_name("../escape").unwrap();
        }
        tar.append_data(
            &mut header,
            "sing-box-1.14.9-linux-arm64/sing-box",
            &b"test"[..],
        )
        .unwrap();
        let bytes = tar.into_inner().unwrap().finish().unwrap();
        c.asset.size = bytes.len() as u64;
        c.asset.sha256 = sha256_hex(&bytes);
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(c.install(dir.path(), &bytes).is_ok(), !link);
    }
}
#[test]
fn desktop_catalog_is_complete() {
    for os in ["linux", "windows", "macos"] {
        for arch in ["x86_64", "aarch64"] {
            for engine in [Engine::SingBox, Engine::Xray] {
                let component = Component::for_target(engine, format!("{os}-{arch}")).unwrap();
                let c = component.package();
                assert!(c.url().starts_with("https://github.com/"));
                assert!(c.url().contains(&format!("/v{}/", c.version())));
                assert!(
                    c.size() > 0
                        && c.sha256().len() == 64
                        && c.sha256().bytes().all(|b| b.is_ascii_hexdigit())
                );
            }
        }
    }
}

fn package(id: Id, platform: &str, bytes: &[u8]) -> Package {
    let mut p = Package::for_target(id, platform.into()).unwrap();
    p.asset.sha256 = sha256_hex(bytes);
    p.asset.size = bytes.len() as u64;
    p
}

#[test]
fn zapret2_installs_only_the_host_binaries_and_lua() {
    let bytes = zip(&[
        ("zapret2-v1.0.7/binaries/linux-x86_64/nfqws2", "x64"),
        ("zapret2-v1.0.7/binaries/linux-arm64/nfqws2", "arm"),
        ("zapret2-v1.0.7/binaries/linux-x86_64/mdig", "tool"),
        ("zapret2-v1.0.7/docs/LICENSE.txt", "MIT"),
        ("zapret2-v1.0.7/lua/zapret-lib.lua", "lib"),
        ("zapret2-v1.0.7/lua/.hidden.lua", "bad"),
        ("zapret2-v1.0.7/lua/nested/evil.lua", "bad"),
        ("zapret2-v1.0.7/lua/../escape.lua", "bad"),
        ("zapret2-v1.0.7/lua/notes.txt", "bad"),
        ("zapret2-v1.0.7/install_easy.sh", "bad"),
    ]);
    let p = package(Id::Zapret2, "linux-x86_64", &bytes);
    let dir = tempfile::tempdir().unwrap();
    let binary = p.install(dir.path(), &bytes).unwrap();
    assert!(binary.path().ends_with("nfqws2"));
    assert_eq!(fs::read(binary.path()).unwrap(), b"x64");
    let root = p.root(dir.path()).unwrap();
    let mut found: Vec<_> = walk(&root);
    found.sort();
    assert_eq!(found, ["LICENSE", "lua/zapret-lib.lua", "nfqws2"]);
}

#[test]
fn flowseal_installs_strategy_data_without_programs() {
    let bytes = zip(&[
        ("zapret-discord-youtube-2.0.0/bin/winws2.exe", "bad"),
        ("zapret-discord-youtube-2.0.0/bin/WinDivert64.sys", "bad"),
        ("zapret-discord-youtube-2.0.0/bin/stun.bin", "blob"),
        (
            "zapret-discord-youtube-2.0.0/lists/list-general.txt",
            "hosts",
        ),
        (
            "zapret-discord-youtube-2.0.0/lists/ipset-all.txt.backup",
            "bad",
        ),
        ("zapret-discord-youtube-2.0.0/lua/blobs.lua", "lua"),
        ("zapret-discord-youtube-2.0.0/utils/test zapret.ps1", "bad"),
        ("zapret-discord-youtube-2.0.0/service.bat", "bad"),
    ]);
    let p = package(Id::FlowsealZapret, "windows-x86_64", &bytes);
    let dir = tempfile::tempdir().unwrap();
    p.install(dir.path(), &bytes).unwrap();
    let mut found = walk(&p.root(dir.path()).unwrap());
    found.sort();
    assert_eq!(
        found,
        ["bin/stun.bin", "lists/list-general.txt", "lua/blobs.lua"]
    );
}

#[test]
fn tool_catalog_matches_supported_platforms() {
    for (id, platforms) in [
        (
            Id::Zapret2,
            &["windows-x86_64", "linux-x86_64", "linux-aarch64"][..],
        ),
        (Id::FlowsealZapret, &["windows-x86_64"][..]),
        (
            Id::AmneziaWg,
            &[
                "windows-x86_64",
                "windows-aarch64",
                "linux-x86_64",
                "linux-aarch64",
            ][..],
        ),
    ] {
        for os in ["linux", "windows", "macos"] {
            for arch in ["x86_64", "aarch64"] {
                let platform = format!("{os}-{arch}");
                let p = Package::for_target(id, platform.clone());
                assert_eq!(p.is_ok(), platforms.contains(&platform.as_str()));
                if let Ok(p) = p {
                    assert!(p.url().starts_with("https://github.com/"));
                    assert!(p.url().contains(p.version()));
                    assert_eq!(p.license(), "MIT");
                }
            }
        }
    }
    for os in ["linux", "windows", "macos"] {
        for arch in ["x86_64", "aarch64"] {
            let p = Package::for_target(Id::OpenVpn, format!("{os}-{arch}"));
            assert_eq!(p.is_ok(), os == "windows", "{os}-{arch}");
            if let Ok(p) = p {
                assert!(
                    p.url()
                        .starts_with("https://build.openvpn.net/downloads/releases/")
                );
                assert!(p.url().contains(&format!("OpenVPN-{}-", p.version())));
                assert!(p.filename().ends_with(".msi"));
                assert_eq!(p.license(), "GPL-2.0-only");
            }
        }
    }
}

fn msi(stream: &str, files: &[(&str, &str)]) -> Vec<u8> {
    let mut builder = cab::CabinetBuilder::new();
    let folder = builder.add_folder(cab::CompressionType::MsZip);
    for (name, _) in files {
        folder.add_file(*name);
    }
    let mut writer = builder.build(Cursor::new(Vec::new())).unwrap();
    let mut data = files.iter();
    while let Some(mut file) = writer.next_file().unwrap() {
        file.write_all(data.next().unwrap().1.as_bytes()).unwrap();
    }
    let cabinet = writer.finish().unwrap().into_inner();
    let mut package =
        msi::Package::create(msi::PackageType::Installer, Cursor::new(Vec::new())).unwrap();
    package
        .write_stream(stream)
        .unwrap()
        .write_all(&cabinet)
        .unwrap();
    package.flush().unwrap();
    package.into_inner().unwrap().into_inner()
}

#[test]
fn openvpn_installs_only_the_engine_libraries_and_dco_from_the_msi() {
    let dco = "1057B5BE_89F7_469C_A3FD_D6662CD1D229";
    let names = [
        ("bin.openvpn.exe", "engine"),
        ("libcrypto_3_x64.dll", "crypto"),
        ("libcrypto_3_arm64.dll", "wrong arch"),
        ("libssl_3_x64.dll", "ssl"),
        ("libpkcs11_helper_1.dll", "pkcs11"),
        ("vcruntime140.dll", "runtime"),
        ("tapctl.exe", "tapctl"),
        ("license.txt", "GPL"),
        ("bin.openvpn_gui.exe", "gui"),
        ("openvpnserv.exe", "service"),
        ("sh.exe", "shell"),
        ("easyrsa", "script"),
    ];
    let mut files: Vec<(String, String)> = names
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    for (key, inf) in [("nx20", "ovpndco"), ("nx21", "ovpndco_nx21")] {
        files.push((format!("{inf}.inf.{dco}"), format!("{key} inf")));
        files.push((format!("ovpndco_{key}.sys.{dco}"), format!("{key} sys")));
        files.push((format!("ovpndco_{key}.cat.{dco}"), format!("{key} cat")));
    }
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    let bytes = msi("openvpn.cab", &files);
    let tmp = tempfile::tempdir().unwrap();
    let p = package(Id::OpenVpn, "windows-x86_64", &bytes);
    let binary = p.install(tmp.path(), &bytes).unwrap();
    assert!(binary.path().ends_with("openvpn.exe"));
    let root = p.root(tmp.path()).unwrap();
    let mut found = walk(&root);
    found.sort();
    assert_eq!(
        found,
        [
            "LICENSE.txt",
            "dco/win10/ovpn-dco.cat",
            "dco/win10/ovpn-dco.inf",
            "dco/win10/ovpn-dco.sys",
            "dco/win11/ovpn-dco.cat",
            "dco/win11/ovpn-dco.inf",
            "dco/win11/ovpn-dco.sys",
            "libcrypto-3-x64.dll",
            "libpkcs11-helper-1.dll",
            "libssl-3-x64.dll",
            "openvpn.exe",
            "tapctl.exe",
            "vcruntime140.dll",
        ]
    );
    assert_eq!(
        fs::read_to_string(root.join("dco/win11/ovpn-dco.sys")).unwrap(),
        "nx21 sys"
    );
    // A package without the expected cabinet or engine never publishes a directory.
    for bad in [
        msi("other.cab", &files),
        msi("openvpn.cab", &[("tapctl.exe", "x")]),
        b"not an msi".to_vec(),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let p = package(Id::OpenVpn, "windows-x86_64", &bad);
        assert!(matches!(p.install(tmp.path(), &bad), Err(Error::Archive)));
        assert!(p.root(tmp.path()).is_err());
    }
}

fn tar_gz(files: &[(&str, &str)]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    for (name, data) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, name, data.as_bytes()).unwrap();
    }
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&tar.into_inner().unwrap()).unwrap();
    gz.finish().unwrap()
}

#[test]
fn amneziawg_layout_keeps_daemon_wintun_and_licenses_only() {
    for (platform, exe, wintun) in [
        ("windows-x86_64", "amneziawg-go.exe", true),
        ("linux-aarch64", "amneziawg-go", false),
    ] {
        let mut p = Package::for_target(Id::AmneziaWg, platform.into()).unwrap();
        assert_eq!(p.license(), "MIT");
        assert!(p.filename().ends_with(&format!("{platform}.tar.gz")));
        let prefix = format!("amneziawg-go-{}-{platform}", p.version());
        let names = [
            format!("{prefix}/{exe}"),
            format!("{prefix}/LICENSE"),
            format!("{prefix}/wintun.dll"),
            format!("{prefix}/LICENSE-Wintun"),
            format!("{prefix}/awg-quick"),
            format!("{prefix}/sub/evil.exe"),
        ];
        let bytes = tar_gz(&names.iter().map(|n| (n.as_str(), "x")).collect::<Vec<_>>());
        p.asset.sha256 = sha256_hex(&bytes);
        p.asset.size = bytes.len() as u64;
        let dir = tempfile::tempdir().unwrap();
        let binary = p.install(dir.path(), &bytes).unwrap();
        let root = binary.path().parent().unwrap();
        let mut got = walk(root);
        got.sort();
        let mut want = vec![exe, "LICENSE"];
        if wintun {
            want.extend(["LICENSE-Wintun", "wintun.dll"]);
        }
        want.sort();
        assert_eq!(got, want);
    }
}

fn walk(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().unwrap().is_dir() {
            out.extend(
                walk(&entry.path())
                    .into_iter()
                    .map(|n| format!("{name}/{n}")),
            );
        } else {
            out.push(name);
        }
    }
    out
}

#[test]
fn helper_wire_names_match_catalog_identifiers() {
    use bydlo_ipc::TunEngine;
    for (engine, id) in [
        (TunEngine::SingBox, Id::SingBox),
        (TunEngine::Xray, Id::Xray),
        (TunEngine::AmneziaWg, Id::AmneziaWg),
        (TunEngine::OpenVpn, Id::OpenVpn),
    ] {
        assert_eq!(serde_json::to_value(engine).unwrap(), id.as_str());
    }
}

#[test]
fn only_amneziawg_is_built_by_the_release_workflow() {
    for id in [
        Id::SingBox,
        Id::Xray,
        Id::Zapret2,
        Id::FlowsealZapret,
        Id::AmneziaWg,
        Id::OpenVpn,
    ] {
        for platform in ["windows-x86_64", "linux-x86_64"] {
            if let Ok(p) = Package::for_target(id, platform.into()) {
                assert_eq!(p.is_built(), id == Id::AmneziaWg, "{id:?} {platform}");
            }
        }
    }
}
