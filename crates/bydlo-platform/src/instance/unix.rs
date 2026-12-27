//! A socket next to the lock. Only the owner of the directory can connect to it.
use std::{
    fs, io,
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
};

pub(super) const SOCKET: &str = "instance.sock";

#[derive(Debug)]
pub(super) struct Listener {
    socket: UnixListener,
    path: PathBuf,
}

impl Listener {
    /// The caller holds the lock, so a file with this name is left from a crash.
    pub(super) fn open(data: &Path) -> io::Result<Self> {
        let path = data.join(SOCKET);
        match fs::remove_file(&path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => (),
        }
        let socket = UnixListener::bind(&path)?;
        let listener = Self { socket, path };
        fs::set_permissions(&listener.path, fs::Permissions::from_mode(0o600))?;
        Ok(listener)
    }

    /// The thread sleeps in `accept` until the process ends.
    pub(super) fn run(&self, show: impl Fn() -> bool + Send + 'static) {
        let Ok(socket) = self.socket.try_clone() else {
            return;
        };
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = socket.accept() {
                if show() {
                    let _ = io::Write::write_all(&mut stream, &[1]);
                }
            }
        });
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub(super) fn send(data: &Path, end: std::time::Instant) -> io::Result<()> {
    let mut stream = UnixStream::connect(data.join(SOCKET))?;
    stream.set_read_timeout(Some(
        end.saturating_duration_since(std::time::Instant::now()),
    ))?;
    io::Read::read_exact(&mut stream, &mut [0])
}
