//! Offline release assembly from pre-fetched, pinned inputs. Never starts an engine.
use bydlo_runtime::components::{Id, Package};
use flate2::{Compression, write::GzEncoder};
use sha2::{Digest, Sha256};
use std::{
    env, fs, io,
    path::{Path, PathBuf},
};
use tar::{Builder, Header};

const LOCK: &str = include_str!("../../../components/components.lock.json");

fn append<W: io::Write>(
    out: &mut Builder<W>,
    name: &str,
    bytes: &[u8],
    mode: u32,
) -> io::Result<()> {
    let mut header = Header::new_gnu();
    header.set_mode(mode);
    header.set_size(bytes.len() as u64);
    header.set_cksum();
    out.append_data(&mut header, name, bytes)
}

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let usage = "offline <app> <inputs> <output-directory> [--pair]";
    let app = PathBuf::from(args.next().ok_or(usage)?);
    let inputs = PathBuf::from(args.next().ok_or(usage)?);
    let output = PathBuf::from(args.next().ok_or(usage)?);
    let pair = match args.next() {
        Some(flag) if flag == "--pair" && args.next().is_none() => true,
        None => false,
        _ => return Err(usage.into()),
    };
    fs::create_dir_all(&output)?;
    if !bydlo_runtime::VERSION
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err("invalid version".into());
    }
    let mut name = format!("bydlo-{}", bydlo_runtime::VERSION);
    if pair {
        name.push_str(&format!("-{}-{}", env::consts::OS, env::consts::ARCH));
    }
    let mut archives = Vec::new();
    for offline in [true, false] {
        let suffix = if offline { "-offline" } else { "" };
        let destination = output.join(format!("{name}{suffix}.tar.gz"));
        if destination.try_exists()? {
            return Err("archive already exists".into());
        }
        let mut tmp = tempfile::NamedTempFile::new_in(&output)?;
        let mut out = Builder::new(GzEncoder::new(tmp.as_file_mut(), Compression::fast()));
        common(&mut out, &app, pair)?;
        if offline {
            components(&mut out, &inputs, pair)?;
        }
        out.into_inner()?.finish()?.sync_all()?;
        archives.push((tmp, destination));
        if !pair {
            break;
        }
    }
    for (tmp, destination) in archives {
        tmp.persist_noclobber(&destination)?;
        println!("{}", destination.display());
    }
    Ok(())
}

fn common<W: io::Write>(out: &mut Builder<W>, app: &Path, pair: bool) -> Result<()> {
    let exe = env::consts::EXE_SUFFIX;
    append(out, &format!("bydlo{exe}"), &fs::read(app)?, 0o755)?;
    if pair && !cfg!(target_os = "macos") {
        let helper = format!("bydlo-helper{exe}");
        append(out, &helper, &fs::read(app.with_file_name(&helper))?, 0o755)?;
    }
    append(out, "LICENSE", include_bytes!("../../../LICENSE"), 0o644)?;
    append(
        out,
        "THIRD_PARTY_NOTICES.md",
        include_bytes!("../../../THIRD_PARTY_NOTICES.md"),
        0o644,
    )?;
    Ok(())
}

fn verified(path: &Path, digest: &str) -> Result<Vec<u8>> {
    let bytes = fs::read(path)?;
    if format!("{:x}", Sha256::digest(&bytes)) != digest {
        return Err("SHA-256 mismatch".into());
    }
    Ok(bytes)
}

fn components<W: io::Write>(out: &mut Builder<W>, inputs: &Path, pair: bool) -> Result<()> {
    let lock: serde_json::Value = serde_json::from_str(LOCK)?;
    append(
        out,
        "components/components.lock.json",
        LOCK.as_bytes(),
        0o644,
    )?;
    let stage = tempfile::tempdir()?;
    let target = format!("{}-{}", env::consts::OS, env::consts::ARCH);
    for id in [
        Id::SingBox,
        Id::Xray,
        Id::OpenVpn,
        Id::AmneziaWg,
        Id::Zapret2,
        Id::FlowsealZapret,
    ] {
        let key = id.as_str();
        let entry = &lock[key];
        if !pair && !matches!(id, Id::SingBox | Id::Xray | Id::OpenVpn) {
            continue;
        }
        if entry["assets"].get(&target).is_none() && !matches!(id, Id::SingBox | Id::Xray) {
            continue;
        }
        let package = Package::current(id)?;
        let filename = package.filename();
        let bytes = verified(&inputs.join(filename), package.sha256())?;
        append(out, &format!("components/{filename}"), &bytes, 0o644)?;
        let digest = entry["source_sha256"]
            .as_str()
            .ok_or("missing source digest")?;
        // These upstream ZIPs already contain the sources and notices. Keep them intact.
        if matches!(id, Id::Zapret2 | Id::FlowsealZapret) {
            if digest != package.sha256() {
                return Err("separate source archive required".into());
            }
            continue;
        }
        let archive = stage.path().join(filename);
        fs::write(&archive, &bytes)?;
        let binary = package.install_file(stage.path(), &archive)?;
        let folder = binary.path().parent().ok_or("missing directory")?;
        let license = if id == Id::OpenVpn {
            "LICENSE.txt"
        } else {
            "LICENSE"
        };
        append(
            out,
            &format!("licenses/{key}.txt"),
            &fs::read(folder.join(license))?,
            0o644,
        )?;
        if folder.join("LICENSE-Wintun").is_file() {
            let name = if id == Id::AmneziaWg {
                "amneziawg-Wintun"
            } else {
                "Wintun"
            };
            append(
                out,
                &format!("licenses/{name}.txt"),
                &fs::read(folder.join("LICENSE-Wintun"))?,
                0o644,
            )?;
        }
        let prefix = if id == Id::Xray { "Xray-core" } else { key };
        let source = format!("{prefix}-source.tar.gz");
        let bytes = verified(&inputs.join(&source), digest)?;
        append(out, &format!("sources/{source}"), &bytes, 0o644)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regular_archive_has_executables_and_notices_only() {
        let temp = tempfile::tempdir().unwrap();
        let app = temp.path().join("app");
        fs::write(&app, b"fixture").unwrap();
        let helper = format!("bydlo-helper{}", env::consts::EXE_SUFFIX);
        fs::write(temp.path().join(&helper), b"helper").unwrap();
        let mut out = Builder::new(Vec::new());
        common(&mut out, &app, true).unwrap();
        let data = out.into_inner().unwrap();
        let mut archive = tar::Archive::new(&data[..]);
        let names: Vec<_> = archive
            .entries()
            .unwrap()
            .map(|item| {
                let item = item.unwrap();
                let path = item.path().unwrap().to_string_lossy().into_owned();
                assert_eq!(
                    item.header().mode().unwrap(),
                    if path.starts_with("bydlo") {
                        0o755
                    } else {
                        0o644
                    }
                );
                path
            })
            .collect();
        let mut expected = vec![format!("bydlo{}", env::consts::EXE_SUFFIX)];
        if !cfg!(target_os = "macos") {
            expected.push(helper);
        }
        expected.extend(["LICENSE".to_owned(), "THIRD_PARTY_NOTICES.md".to_owned()]);
        assert_eq!(names, expected);
        assert!(verified(&app, "invalid").is_err());
    }
}
