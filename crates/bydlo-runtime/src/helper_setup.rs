//! Helper service of an AppImage (ADR-0004). The image is mounted by the user, so the service
//! cannot run from it: after consent and the system's password prompt, `pkexec` runs a fixed
//! script that copies the helper and the engine archives to a root-owned directory.
use crate::{
    components::{bundle_dir, sha256_hex},
    safety::{GuardedAction, SafetyError, SafetyPolicy},
};
use std::{
    fs, io,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

const SCRIPT: &str = include_str!("helper_setup.sh");
/// Setuid root. Never looked up in the user's PATH.
const PKEXEC: &str = "/usr/bin/pkexec";
const INSTALLED: &str = "/opt/bydlo-helper/bydlo-helper";
const HELPER: &str = "bydlo-helper";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Safety(#[from] SafetyError),
    /// No pkexec, systemd or root-owned `/opt`, or not running from an AppImage.
    #[error("the helper cannot be installed from an AppImage on this system")]
    Unavailable,
    #[error("the request for administrator rights was declined")]
    Declined,
    #[error("another BYDLO installation owns the helper service")]
    Foreign,
    #[error("the helper service could not be changed")]
    Failed,
    #[error("cannot read the helper from the AppImage")]
    Io(#[from] io::Error),
}

/// Whether the helper copied from an AppImage is present, whatever its version.
pub fn installed() -> bool {
    cfg!(target_os = "linux") && Path::new(INSTALLED).exists()
}

/// Install the helper of this AppImage, or replace the one of another version.
/// Blocks until the password prompt is answered and the service accepts connections.
pub fn install(policy: SafetyPolicy) -> Result<(), Error> {
    let policy = allowed(policy)?;
    let payload = payload(&bundle_dir().ok_or(Error::Unavailable)?)?;
    run(policy, &["install", &sha256_hex(&payload)], &payload)?;
    #[cfg(target_os = "linux")]
    crate::engines::helper::wait_ready().map_err(|_| Error::Failed)?;
    Ok(())
}

/// Stop and remove the service and the files that [`install`] created.
pub fn remove(policy: SafetyPolicy) -> Result<(), Error> {
    run(allowed(policy)?, &["remove"], &[])
}

fn allowed(policy: SafetyPolicy) -> Result<SafetyPolicy, Error> {
    let policy = policy.with_process();
    policy.ensure_allowed(GuardedAction::PrivilegedOperation)?;
    if crate::desktop::appimage().is_none() || !Path::new(PKEXEC).exists() {
        return Err(Error::Unavailable);
    }
    Ok(policy)
}

/// The helper and the engine archives as they lie next to each other after the installation.
fn payload(bundle: &Path) -> io::Result<Vec<u8>> {
    let mut out = tar::Builder::new(Vec::new());
    append(&mut out, HELPER, &fs::read(bundle.join(HELPER))?, 0o755)?;
    let mut names = fs::read_dir(bundle.join("components"))?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    names.sort();
    for name in names {
        let bytes = fs::read(bundle.join("components").join(&name))?;
        append(&mut out, Path::new("components").join(name), &bytes, 0o644)?;
    }
    out.into_inner()
}

fn append(
    out: &mut tar::Builder<Vec<u8>>,
    name: impl AsRef<Path>,
    bytes: &[u8],
    mode: u32,
) -> io::Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_mode(mode);
    header.set_size(bytes.len() as u64);
    out.append_data(&mut header, name, bytes)
}

fn run(policy: SafetyPolicy, args: &[&str], input: &[u8]) -> Result<(), Error> {
    policy.ensure_allowed(GuardedAction::PrivilegedOperation)?;
    let mut child = Command::new(PKEXEC)
        .args(["/bin/sh", "-c", SCRIPT, "bydlo-helper-setup"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        // A declined prompt or an early refusal closes the pipe: the exit code has the reason.
        let _ = stdin.write_all(input);
    }
    outcome(child.wait()?.code())
}

/// Exit codes of `helper_setup.sh` and of pkexec itself (126 and 127).
fn outcome(code: Option<i32>) -> Result<(), Error> {
    match code {
        Some(0) => Ok(()),
        Some(10) => Err(Error::Unavailable),
        Some(11) => Err(Error::Foreign),
        Some(126 | 127) => Err(Error::Declined),
        _ => Err(Error::Failed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn payload_has_the_helper_and_the_archives_only() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("components")).unwrap();
        for (name, data) in [
            ("bydlo", "app"),
            (HELPER, "helper"),
            ("components/b.zip", "b"),
            ("components/a.tar.gz", "a"),
        ] {
            fs::write(dir.path().join(name), data).unwrap();
        }
        let bytes = payload(dir.path()).unwrap();
        assert_eq!(bytes, payload(dir.path()).unwrap());
        let mut archive = tar::Archive::new(&bytes[..]);
        let entries: Vec<_> = archive
            .entries()
            .unwrap()
            .map(|entry| {
                let mut entry = entry.unwrap();
                let mut text = String::new();
                entry.read_to_string(&mut text).unwrap();
                let name = entry.path().unwrap().to_string_lossy().replace('\\', "/");
                (name, entry.header().mode().unwrap(), text)
            })
            .collect();
        let expected = [
            (HELPER, 0o755, "helper"),
            ("components/a.tar.gz", 0o644, "a"),
            ("components/b.zip", 0o644, "b"),
        ]
        .map(|(name, mode, text)| (name.to_owned(), mode, text.to_owned()));
        assert_eq!(entries, expected);
    }

    #[test]
    fn exit_codes_match_the_script() {
        for line in ["unavailable=10", "foreign=11", "corrupt=12", "failed=13"] {
            assert!(SCRIPT.lines().any(|l| l == line), "{line}");
        }
        assert!(outcome(Some(0)).is_ok());
        assert!(matches!(outcome(Some(10)), Err(Error::Unavailable)));
        assert!(matches!(outcome(Some(11)), Err(Error::Foreign)));
        assert!(matches!(outcome(Some(126)), Err(Error::Declined)));
        for code in [Some(1), Some(12), Some(13), None] {
            assert!(matches!(outcome(code), Err(Error::Failed)), "{code:?}");
        }
    }

    #[test]
    fn safe_mode_refuses_before_anything_else() {
        let policy = SafetyPolicy::from_sources(
            |key| (key == "BYDLO_SAFE_DEV").then(|| "1".into()),
            Vec::<String>::new(),
        );
        assert!(matches!(install(policy), Err(Error::Safety(_))));
        assert!(matches!(remove(policy), Err(Error::Safety(_))));
    }
}
