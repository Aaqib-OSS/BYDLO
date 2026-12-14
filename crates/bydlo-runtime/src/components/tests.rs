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
fn fixture(bytes: &[u8]) -> Component {
    let mut c = Component::for_target(Engine::Xray, "windows-x86_64".into()).unwrap();
    c.asset.sha256 = format!("{:x}", Sha256::digest(bytes));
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
fn tar_installs_only_regular_members() {
    for link in [false, true] {
        let mut c = Component::for_target(Engine::SingBox, "linux-aarch64".into()).unwrap();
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
        c.asset.sha256 = format!("{:x}", Sha256::digest(&bytes));
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(c.install(dir.path(), &bytes).is_ok(), !link);
    }
}
#[test]
fn desktop_catalog_is_complete() {
    for os in ["linux", "windows", "macos"] {
        for arch in ["x86_64", "aarch64"] {
            for engine in [Engine::SingBox, Engine::Xray] {
                let c = Component::for_target(engine, format!("{os}-{arch}")).unwrap();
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
