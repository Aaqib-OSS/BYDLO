//! Offline release assembly from pre-fetched, pinned inputs. Never starts an engine.
use bydlo_core::config_import::Engine;
use bydlo_runtime::components::Component;
use flate2::{Compression, write::GzEncoder};
use sha2::{Digest, Sha256};
use std::{env, fs, io, path::PathBuf};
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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let [app, inputs, output]: [PathBuf; 3] = env::args_os()
        .skip(1)
        .map(PathBuf::from)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| "offline <app> <inputs> <output-directory>")?;
    let lock: serde_json::Value = serde_json::from_str(LOCK)?;
    fs::create_dir_all(&output)?;
    let destination = output.join(format!("bydlo-{}-offline.tar.gz", bydlo_runtime::VERSION));
    let mut tmp = tempfile::NamedTempFile::new_in(&output)?;
    let mut out = Builder::new(GzEncoder::new(tmp.as_file_mut(), Compression::fast()));
    append(
        &mut out,
        &format!("bydlo{}", env::consts::EXE_SUFFIX),
        &fs::read(app)?,
        0o755,
    )?;
    append(
        &mut out,
        "components/components.lock.json",
        LOCK.as_bytes(),
        0o644,
    )?;
    append(
        &mut out,
        "LICENSE",
        include_bytes!("../../../LICENSE"),
        0o644,
    )?;
    append(
        &mut out,
        "THIRD_PARTY_NOTICES.md",
        include_bytes!("../../../THIRD_PARTY_NOTICES.md"),
        0o644,
    )?;
    let stage = tempfile::tempdir()?;
    for (engine, id, source) in [
        (Engine::SingBox, "sing-box", "sing-box-source.tar.gz"),
        (Engine::Xray, "xray", "Xray-core-source.tar.gz"),
    ] {
        let c = Component::current(engine)?;
        let bytes = fs::read(inputs.join(c.filename()))?;
        // Validate the same bytes we ship and extract the upstream license.
        let archive = stage.path().join(c.filename());
        fs::write(&archive, &bytes)?;
        let binary = c.install_file(stage.path(), &archive)?;
        let folder = binary.path().parent().ok_or("missing directory")?;
        append(
            &mut out,
            &format!("components/{}", c.filename()),
            &bytes,
            0o644,
        )?;
        append(
            &mut out,
            &format!("licenses/{id}.txt"),
            &fs::read(folder.join("LICENSE"))?,
            0o644,
        )?;
        if folder.join("LICENSE-Wintun").is_file() {
            append(
                &mut out,
                "licenses/Wintun.txt",
                &fs::read(folder.join("LICENSE-Wintun"))?,
                0o644,
            )?;
        }
        let bytes = fs::read(inputs.join(source))?;
        if format!("{:x}", Sha256::digest(&bytes))
            != lock[id]["source_sha256"]
                .as_str()
                .ok_or("missing source digest")?
        {
            return Err("source SHA-256 mismatch".into());
        }
        append(&mut out, &format!("sources/{source}"), &bytes, 0o644)?;
    }
    out.into_inner()?.finish()?.sync_all()?;
    tmp.persist_noclobber(&destination)?;
    println!("{}", destination.display());
    Ok(())
}
