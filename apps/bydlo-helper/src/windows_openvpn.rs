//! OpenVPN 2.7 with DCO on Windows (ADR-0003).
//!
//! The official MSI is never run. The helper extracts the engine, `tapctl.exe` and the signed DCO
//! driver from the verified package into a fresh protected directory for every operation.
//! Driver setup is a separate, explicit request: it stages the driver with the system `pnputil`
//! and creates one dedicated adapter. Sessions only use that adapter and never install anything.
use bydlo_core::{openvpn, profile::Secret};
use bydlo_ipc::{Config, Refusal};
use bydlo_runtime::{
    components::{Id, Package},
    safety::{GuardedAction, SafetyPolicy},
};
use process_wrap::std::{ChildWrapper, CommandWrap, CreationFlags, JobObject, KillOnDrop};
use std::{
    ffi::OsStr,
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

/// The only adapter BYDLO creates for OpenVPN. Existing adapters are never reconfigured.
pub(super) const ADAPTER: &str = "BYDLO-OpenVPN";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const READY: &str = "Initialization Sequence Completed";

/// Read-only validation of a session request. `installed` reports the dedicated adapter.
pub(super) fn plan(
    version: &str,
    config: &Config,
    installed: bool,
) -> Result<Secret<String>, Refusal> {
    let package = Package::current(Id::OpenVpn).map_err(|_| Refusal::Component)?;
    if version != package.version() {
        return Err(Refusal::VersionMismatch);
    }
    // Parse again: the request text must stay inside the safe subset.
    let parsed = openvpn::parse(&config.0).map_err(|_| Refusal::InvalidConfig)?;
    if !installed {
        return Err(Refusal::Driver);
    }
    parsed
        .render_windows(ADAPTER)
        .map_err(|_| Refusal::InvalidConfig)
}

/// A verified copy of the package in a fresh directory below the protected helper state.
struct Extracted {
    files: tempfile::TempDir,
    root: PathBuf,
    engine: PathBuf,
}
fn extract(dir: &Path) -> io::Result<Extracted> {
    let package = Package::current(Id::OpenVpn).map_err(io::Error::other)?;
    let files = tempfile::tempdir_in(dir.join("helper-state"))?;
    let binary = package
        .install_offline(files.path(), dir)
        .map_err(io::Error::other)?;
    let engine = binary.path().to_owned();
    let root = engine
        .parent()
        .ok_or(io::ErrorKind::InvalidInput)?
        .to_owned();
    Ok(Extracted {
        files,
        root,
        engine,
    })
}

/// Start the engine and wait until it reports an established tunnel. The returned directory
/// holds the verified engine and must live as long as the process.
pub(super) fn start(
    dir: &Path,
    config: Secret<String>,
) -> io::Result<(Box<dyn ChildWrapper>, tempfile::TempDir)> {
    SafetyPolicy::from_process()
        .ensure_allowed(GuardedAction::StartEngine)
        .map_err(io::Error::other)?;
    let files = extract(dir)?;
    // The configuration holds keys. It lives in the fresh protected directory only until the
    // engine has read it, and the tempdir removes everything when the session ends.
    let profile = files.root.join("bydlo.ovpn");
    std::fs::File::create_new(&profile)?.write_all(config.expose().as_bytes())?;
    drop(config);
    let mut cmd = CommandWrap::with_new(&files.engine, |c| {
        c.args(["--config", "bydlo.ovpn", "--suppress-timestamps"])
            .current_dir(&files.root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
    });
    cmd.wrap(CreationFlags(CREATE_NO_WINDOW))
        .wrap(JobObject)
        .wrap(KillOnDrop);
    let mut child = cmd.spawn()?;
    let stdout = child.stdout().take().ok_or(io::ErrorKind::BrokenPipe)?;
    // Drain the output for the whole session so the engine never blocks on a full pipe.
    // Lines are only matched against fixed markers and never stored or logged.
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new().spawn(move || {
        let mut first = true;
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if std::mem::take(&mut first) {
                let _ = tx.send(Event::Parsed);
            }
            if line.contains(READY) {
                let _ = tx.send(Event::Ready);
            } else if line.contains("AUTH_FAILED") {
                let _ = tx.send(Event::Failed);
            }
        }
    })?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if child.try_wait()?.is_some() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        match rx.recv_timeout(Duration::from_millis(100)) {
            // Options are parsed before the first line: remove the keys from disk.
            Ok(Event::Parsed) => {
                let _ = std::fs::remove_file(&profile);
            }
            Ok(Event::Ready) => {
                let _ = std::fs::remove_file(&profile);
                return Ok((child, files.files));
            }
            Ok(Event::Failed) => return Err(io::ErrorKind::PermissionDenied.into()),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
    }
}
enum Event {
    Parsed,
    Ready,
    Failed,
}

/// Windows 11 starts at build 22000 and needs the nx21 driver build.
#[allow(unsafe_code)]
fn windows_build() -> io::Result<u32> {
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let key = wide(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
    let value = wide("CurrentBuildNumber");
    let mut buffer = [0u16; 32];
    let mut size = (buffer.len() * 2) as u32;
    // SAFETY: NUL-terminated names, a writable buffer and its size in bytes. Read only.
    let code = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    let text = String::from_utf16_lossy(&buffer[..(size as usize / 2).min(buffer.len())]);
    text.trim_end_matches('\0')
        .parse()
        .map_err(|_| io::ErrorKind::InvalidData.into())
}

/// Driver files for this Windows build, relative to the extracted package.
pub(super) fn driver_inf(build: u32) -> &'static str {
    if build >= 22000 {
        "dco/win11/ovpn-dco.inf"
    } else {
        "dco/win10/ovpn-dco.inf"
    }
}

#[allow(unsafe_code)]
fn system_directory() -> io::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buffer = [0u16; 260];
    // SAFETY: the buffer is writable and its length is passed in characters.
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 || len >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(std::ffi::OsString::from_wide(&buffer[..len]).into())
}

/// Run a fixed program with fixed arguments and return its exit code.
fn run(program: &Path, args: &[&OsStr], cwd: &Path, limit: Duration) -> io::Result<i32> {
    use std::os::windows::process::CommandExt;
    let mut child = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()?;
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait()? {
            return status.code().ok_or(io::ErrorKind::Interrupted.into());
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Stage the signed DCO driver and create the dedicated adapter. Called only from the
/// journal after the user consented in the app. A reboot request counts as a failure.
pub(super) fn install(dir: &Path) -> io::Result<()> {
    SafetyPolicy::from_process()
        .ensure_allowed(GuardedAction::PrivilegedOperation)
        .map_err(io::Error::other)?;
    let files = extract(dir)?;
    let inf = files.root.join(driver_inf(windows_build()?));
    let pnputil = system_directory()?.join("pnputil.exe");
    let args = [
        OsStr::new("/add-driver"),
        inf.as_os_str(),
        OsStr::new("/install"),
    ];
    match run(&pnputil, &args, &files.root, Duration::from_secs(120))? {
        0 => {}
        // ERROR_SUCCESS_REBOOT_REQUIRED: the adapter cannot be created before a restart.
        3010 => return Err(io::ErrorKind::ResourceBusy.into()),
        _ => return Err(io::ErrorKind::PermissionDenied.into()),
    }
    let tapctl = files.root.join("tapctl.exe");
    let args = ["create", "--hwid", "ovpn-dco", "--name", ADAPTER].map(OsStr::new);
    if run(&tapctl, &args, &files.root, Duration::from_secs(60))? != 0 {
        return Err(io::ErrorKind::Other.into());
    }
    Ok(())
}

/// Remove the dedicated adapter. The staged driver package stays in the driver store.
pub(super) fn remove(dir: &Path) -> io::Result<()> {
    SafetyPolicy::from_process()
        .ensure_allowed(GuardedAction::PrivilegedOperation)
        .map_err(io::Error::other)?;
    let files = extract(dir)?;
    let tapctl = files.root.join("tapctl.exe");
    let args = ["delete", ADAPTER].map(OsStr::new);
    if run(&tapctl, &args, &files.root, Duration::from_secs(60))? != 0 {
        return Err(io::ErrorKind::Other.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CA: &str = "<ca>\n-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n</ca>\n";

    fn request(extra: &str) -> Config {
        Config(format!(
            "client\ndev tun\nremote vpn.example.org 1194\nauth-user-pass\n{CA}\
             <auth-user-pass>\nalice\nfake-password\n</auth-user-pass>\n{extra}"
        ))
    }

    #[test]
    fn sessions_need_the_pinned_version_a_safe_config_and_the_driver() {
        let version = Package::current(Id::OpenVpn).unwrap().version().to_owned();
        assert_eq!(
            plan("0.0.0", &request(""), true).err(),
            Some(Refusal::VersionMismatch)
        );
        for extra in [
            "up evil.cmd\n",
            "plugin x.dll\n",
            "ca C:\\ca.pem\n",
            "dev-node Ethernet\n",
        ] {
            assert_eq!(
                plan(&version, &request(extra), true).err(),
                Some(Refusal::InvalidConfig),
                "{extra}"
            );
        }
        assert_eq!(
            plan(&version, &request(""), false).err(),
            Some(Refusal::Driver)
        );
        let text = plan(&version, &request(""), true).unwrap();
        assert!(
            text.expose()
                .contains("dev-node BYDLO-OpenVPN\nscript-security 1\n")
        );
        assert!(text.expose().contains("windows-driver ovpn-dco\n"));
    }

    #[test]
    fn driver_build_selects_the_matching_inf() {
        assert_eq!(driver_inf(19045), "dco/win10/ovpn-dco.inf");
        assert_eq!(driver_inf(22000), "dco/win11/ovpn-dco.inf");
        assert_eq!(driver_inf(26100), "dco/win11/ovpn-dco.inf");
    }
}
