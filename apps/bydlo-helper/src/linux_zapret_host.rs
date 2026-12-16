//! Real system calls of the Linux Zapret backend: the verified zapret2 package, the
//! `nfqws2` child and the nftables CLI. Each call checks the process safety policy
//! again, so a development shell with `BYDLO_SAFE_DEV=1` cannot change anything.
use bydlo_helper::linux_zapret::{LinuxZapret, Os};
use bydlo_runtime::{
    components::{Id, Package},
    safety::{GuardedAction, SafetyPolicy, ensure_process_allows},
    zapret::{Plan, Session},
};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::Mutex,
    time::{Duration, Instant},
};

/// nfqws2 exits at once on a bad option, a missing file or a busy queue.
const READY: Duration = Duration::from_millis(1500);
/// Fixed nftables CLI locations. PATH is never searched. The last one is the NixOS system
/// profile; it resolves into the root-controlled Nix store.
const NFT: [&str; 4] = [
    "/usr/sbin/nft",
    "/sbin/nft",
    "/usr/bin/nft",
    "/run/current-system/sw/bin/nft",
];

/// `dir` holds the offline component bundle next to the helper; `state` is the
/// root-only helper state directory checked by `linux_host::open`.
pub(super) fn open(
    policy: SafetyPolicy,
    dir: PathBuf,
    state: PathBuf,
) -> Session<LinuxZapret<Host>> {
    let host = Host {
        dir,
        child: Mutex::new(None),
    };
    Session::new(LinuxZapret::new(host, state, policy), policy)
}

pub(super) struct Host {
    dir: PathBuf,
    child: Mutex<Option<Child>>,
}

/// The first existing candidate, resolved through merged-/usr links, must be
/// root-owned and not writable by others along its whole path.
fn nft_binary() -> io::Result<PathBuf> {
    for candidate in NFT {
        let Ok(path) = Path::new(candidate).canonicalize() else {
            continue;
        };
        crate::install::ensure_root_owned(&path)?;
        return Ok(path);
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "nftables (nft) is required for Zapret",
    ))
}

fn wait(child: &mut Child, limit: Duration) -> io::Result<ExitStatus> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

impl Os for Host {
    fn stage(&mut self, dir: &Path, plan: &Plan) -> io::Result<PathBuf> {
        let zapret = Package::current(Id::Zapret2).map_err(io::Error::other)?;
        zapret
            .install_offline(dir, &self.dir)
            .map_err(io::Error::other)?;
        let cwd = zapret.root(dir).map_err(io::Error::other)?;
        for (name, text) in plan.lists() {
            // Linux list names are plain file names checked against the presets.
            if name.contains('/') || name.starts_with('.') {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            fs::write(cwd.join(name), text)?;
        }
        for name in plan.resources() {
            if !cwd.join(&name).is_file() {
                return Err(io::ErrorKind::NotFound.into());
            }
        }
        Ok(cwd)
    }

    fn spawn(&mut self, cwd: &Path, executable: &str, args: &[String]) -> io::Result<()> {
        ensure_process_allows(GuardedAction::StartEngine)?;
        let mut slot = self.child.lock().map_err(|_| io::ErrorKind::Other)?;
        if slot.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let child = slot.insert(
            Command::new(cwd.join(executable))
                .args(args)
                .current_dir(cwd)
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        if wait(child, READY).is_ok() {
            *slot = None;
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }

    fn alive(&self) -> bool {
        self.child
            .lock()
            .ok()
            .and_then(|mut slot| {
                slot.as_mut()
                    .map(|child| matches!(child.try_wait(), Ok(None)))
            })
            .unwrap_or(false)
    }

    fn stop(&mut self) -> io::Result<()> {
        let mut slot = self.child.lock().map_err(|_| io::ErrorKind::Other)?;
        let Some(child) = slot.as_mut() else {
            return Ok(());
        };
        if child.try_wait()?.is_none() {
            child.kill()?;
        }
        wait(child, Duration::from_secs(3))?;
        *slot = None;
        Ok(())
    }

    fn nft(&mut self, script: &str) -> io::Result<()> {
        ensure_process_allows(GuardedAction::PrivilegedOperation)?;
        let mut child = Command::new(nft_binary()?)
            .args(["-f", "-"])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let written = child
            .stdin
            .take()
            .ok_or(io::Error::from(io::ErrorKind::BrokenPipe))
            .and_then(|mut input| input.write_all(script.as_bytes()));
        let status = match wait(&mut child, Duration::from_secs(5)) {
            Ok(status) => status,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };
        written?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other("nft rejected the Zapret table"))
        }
    }
}
