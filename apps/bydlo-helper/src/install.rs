//! Register the helper as a system service. Runs elevated, only as an explicit user action
//! confirmed by the OS, and only after the safety policy allowed it.
use crate::owner::Owner;
use std::{io, path::Path};

#[cfg(any(windows, test))]
pub(crate) const WINDOWS_SERVICE: &str = "BYDLOHelper";
#[cfg(any(target_os = "macos", test))]
const LAUNCHD_LABEL: &str = "org.bydlo.helper";

/// Unix service definitions: an absolute path without quoting or expansion characters.
#[cfg(any(unix, test))]
fn command_text(exe: &Path) -> io::Result<&str> {
    let text = exe.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    let unsafe_char = |c: char| c.is_control() || matches!(c, '"' | '\\' | '%' | '$' | '\'');
    if !text.starts_with('/') || text.chars().any(unsafe_char) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(text)
}

/// systemd unit of the helper. `KillMode=control-group` ends an engine child together with
/// a crashed helper, so the journal never has to signal a stored PID.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
pub(crate) fn systemd_unit(exe: &Path, owner: &Owner) -> io::Result<String> {
    Ok(format!(
        "[Unit]\nDescription=BYDLO privileged helper\n\n\
         [Service]\nExecStart=\"{}\" serve --owner {}\nRestart=on-failure\n\
         UMask=0077\nStateDirectory=bydlo-helper\nStateDirectoryMode=0700\n\
         KillMode=control-group\n\n[Install]\nWantedBy=multi-user.target\n",
        command_text(exe)?,
        owner.as_str()
    ))
}

/// launchd daemon definition of the helper.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn launchd_plist(exe: &Path, owner: &Owner) -> io::Result<String> {
    let arguments: String = [command_text(exe)?, "serve", "--owner", owner.as_str()]
        .iter()
        .map(|arg| {
            let arg = arg
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            format!("\t\t<string>{arg}</string>\n")
        })
        .collect();
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n\
         \t<key>Label</key>\n\t<string>{LAUNCHD_LABEL}</string>\n\
         \t<key>ProgramArguments</key>\n\t<array>\n{arguments}\t</array>\n\
         \t<key>RunAtLoad</key>\n\t<true/>\n\
         \t<key>KeepAlive</key>\n\t<true/>\n\
         </dict>\n</plist>\n"
    ))
}

/// A root service must not run a binary that an ordinary user can replace: the file and
/// every parent directory must be owned by root and not writable by group or others.
#[cfg(unix)]
pub(crate) fn ensure_root_owned(exe: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    for path in exe.ancestors() {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "helper binary and its directories must be root-owned and not writable by others",
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn run(program: &str, args: &[&str]) -> io::Result<()> {
    let status = std::process::Command::new(program).args(args).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("{program} failed")))
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
const UNIT_PATH: &str = "/etc/systemd/system/bydlo-helper.service";

#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn install(exe: &Path, owner: &Owner) -> io::Result<()> {
    ensure_root_owned(exe)?;
    std::fs::write(UNIT_PATH, systemd_unit(exe, owner)?)?;
    run("systemctl", &["daemon-reload"])?;
    run("systemctl", &["enable", "--now", "bydlo-helper.service"])
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn uninstall() -> io::Result<()> {
    let _ = run("systemctl", &["disable", "--now", "bydlo-helper.service"]);
    remove_if_present(Path::new(UNIT_PATH))?;
    remove_if_present(Path::new(crate::server::SOCKET))?;
    run("systemctl", &["daemon-reload"])
}

#[cfg(target_os = "macos")]
const PLIST_PATH: &str = "/Library/LaunchDaemons/org.bydlo.helper.plist";

#[cfg(target_os = "macos")]
pub(crate) fn install(exe: &Path, owner: &Owner) -> io::Result<()> {
    ensure_root_owned(exe)?;
    std::fs::write(PLIST_PATH, launchd_plist(exe, owner)?)?;
    run("launchctl", &["bootstrap", "system", PLIST_PATH])
}

#[cfg(target_os = "macos")]
pub(crate) fn uninstall() -> io::Result<()> {
    let _ = run(
        "launchctl",
        &["bootout", &format!("system/{LAUNCHD_LABEL}")],
    );
    remove_if_present(Path::new(PLIST_PATH))?;
    remove_if_present(Path::new(crate::server::SOCKET))
}

#[cfg(unix)]
fn remove_if_present(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// The helper must be installed under Program Files, which ordinary users cannot modify.
#[cfg(windows)]
pub(crate) fn ensure_protected_location(exe: &Path, program_files: &Path) -> io::Result<()> {
    let lower = |p: &Path| p.to_string_lossy().to_lowercase();
    let exe = lower(exe);
    let root = lower(program_files);
    let root = root.trim_end_matches('\\');
    if root.is_empty() || !exe.starts_with(&format!("{root}\\")) || exe.contains("..") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the helper must be installed under Program Files",
        ));
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn install(exe: &Path, owner: &Owner) -> io::Result<()> {
    use std::ffi::OsString;
    use windows_service::{
        service::{ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceType},
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    let program_files = std::env::var_os("ProgramFiles").ok_or(io::ErrorKind::NotFound)?;
    ensure_protected_location(exe, Path::new(&program_files))?;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(io::Error::other)?;
    let info = ServiceInfo {
        name: OsString::from(WINDOWS_SERVICE),
        display_name: OsString::from("BYDLO Helper"),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.to_owned(),
        launch_arguments: ["serve", "--owner", owner.as_str()]
            .map(OsString::from)
            .to_vec(),
        dependencies: Vec::new(),
        account_name: None,
        account_password: None,
    };
    let service = manager
        .create_service(&info, ServiceAccess::START)
        .map_err(io::Error::other)?;
    service.start::<&str>(&[]).map_err(io::Error::other)
}

#[cfg(windows)]
pub(crate) fn uninstall() -> io::Result<()> {
    use windows_service::{
        service::{ServiceAccess, ServiceState},
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(io::Error::other)?;
    let Ok(service) = manager.open_service(
        WINDOWS_SERVICE,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    ) else {
        return Ok(());
    };
    if service
        .query_status()
        .is_ok_and(|status| status.current_state != ServiceState::Stopped)
    {
        let _ = service.stop();
    }
    service.delete().map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner() -> Owner {
        Owner::uid("1000").unwrap()
    }

    #[test]
    fn systemd_unit_runs_the_installed_binary_for_one_owner() {
        let unit = systemd_unit(Path::new("/opt/bydlo/bydlo-helper"), &owner()).unwrap();
        assert!(unit.contains("\nExecStart=\"/opt/bydlo/bydlo-helper\" serve --owner 1000\n"));
        assert!(unit.contains("WantedBy=multi-user.target"));
        assert!(unit.contains("\nKillMode=control-group\n"));
        assert!(unit.contains("\nStateDirectory=bydlo-helper\n"));
    }

    #[test]
    fn launchd_plist_keeps_the_helper_alive() {
        let plist = launchd_plist(Path::new("/Applications/BYDLO & Co/helper"), &owner()).unwrap();
        assert!(plist.contains("<string>org.bydlo.helper</string>"));
        assert!(plist.contains("<string>/Applications/BYDLO &amp; Co/helper</string>"));
        assert!(plist.contains("<string>--owner</string>\n\t\t<string>1000</string>"));
        assert!(plist.contains("<key>KeepAlive</key>"));
    }

    #[test]
    fn suspicious_binary_paths_are_refused() {
        for bad in [
            "relative/helper",
            "/opt/a\"b",
            "/opt/$HOME",
            "/opt/a\nb",
            "/opt/%h",
        ] {
            assert!(systemd_unit(Path::new(bad), &owner()).is_err(), "{bad:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn user_owned_binaries_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("bydlo-helper");
        std::fs::write(&exe, b"").unwrap();
        assert_eq!(
            ensure_root_owned(&exe).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[cfg(windows)]
    #[test]
    fn only_program_files_is_a_protected_location() {
        let root = Path::new(r"C:\Program Files");
        assert!(
            ensure_protected_location(Path::new(r"C:\Program Files\BYDLO\h.exe"), root).is_ok()
        );
        assert!(
            ensure_protected_location(Path::new(r"c:\program files\BYDLO\h.exe"), root).is_ok()
        );
        for bad in [
            r"C:\Users\a\BYDLO\h.exe",
            r"C:\Program Files Evil\h.exe",
            r"C:\Program Files\..\Users\h.exe",
        ] {
            assert!(
                ensure_protected_location(Path::new(bad), root).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn windows_service_name_is_stable() {
        assert_eq!(WINDOWS_SERVICE, "BYDLOHelper");
    }
}
