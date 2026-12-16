//! Local transport: a Unix socket owned by the owner (mode 0600) or a named pipe whose DACL
//! admits only SYSTEM and the owner. The OS-reported caller is checked again on every accept.
use crate::{
    dispatch::{Connection, Next, Services},
    owner::Owner,
};
use bydlo_ipc::{FrameError, Refusal, Request, Response, body_len, decode, encode};
use bydlo_runtime::safety::{GuardedAction, SafetyPolicy};
use std::{
    io,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};

/// A client that sends nothing for this long is disconnected.
const IDLE: Duration = Duration::from_secs(300);

// This guard also runs when the runtime cancels an in-flight connection.
struct Session<S: Services> {
    services: Arc<Mutex<S>>,
    connection: Connection,
}
impl<S: Services> Drop for Session<S> {
    fn drop(&mut self) {
        if let Ok(mut services) = self.services.lock() {
            self.connection.disconnect(&mut *services);
        }
    }
}

/// Serve one authorized connection until it closes or breaks the protocol.
pub(crate) async fn run<T, S>(
    mut stream: T,
    policy: SafetyPolicy,
    services: Arc<Mutex<S>>,
) -> Result<(), FrameError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    S: Services,
{
    let mut session = Session {
        services,
        connection: Connection::default(),
    };
    loop {
        let mut header = [0; 4];
        match timeout(IDLE, stream.read_exact(&mut header)).await {
            Err(_) => return Ok(()),
            Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(result) => result?,
        };
        let mut body = vec![0; body_len(header)?];
        timeout(IDLE, stream.read_exact(&mut body))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        let (response, next) = match decode::<Request>(&body) {
            Ok(request) => {
                let mut services = session
                    .services
                    .lock()
                    .map_err(|_| io::Error::other("service unavailable"))?;
                session.connection.handle(&policy, &mut *services, &request)
            }
            Err(_) => (
                Response::Refused {
                    reason: Refusal::Failed,
                },
                Next::Close,
            ),
        };
        let frame = encode(&response)?;
        timeout(IDLE, async {
            stream.write_all(&frame).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        if next == Next::Close {
            return Ok(());
        }
    }
}

pub(crate) async fn serve<S: Services + Send + 'static>(
    owner: Owner,
    policy: SafetyPolicy,
    services: S,
) -> io::Result<()> {
    let services = Arc::new(Mutex::new(services));
    // Keep retries scoped to this server, including when service shutdown cancels it.
    tokio::select! {
        result = accept(owner, policy, services.clone()) => result,
        result = retry_recovery(policy, services) => result,
    }
}

async fn retry_recovery<S: Services>(
    policy: SafetyPolicy,
    services: Arc<Mutex<S>>,
) -> io::Result<()> {
    const FIRST: Duration = Duration::from_secs(1);
    const MAX: Duration = Duration::from_secs(60);
    let mut delay = FIRST;
    loop {
        tokio::time::sleep(delay).await;
        let mut service = services
            .lock()
            .map_err(|_| io::Error::other("service unavailable"))?;
        // Check and restore under the same lock as IPC. Never retry a stale session
        // after a manual restore and a new connection during the delay.
        delay = if service.activity() == bydlo_ipc::Activity::Recovering {
            policy
                .ensure_allowed(GuardedAction::PrivilegedOperation)
                .map_err(io::Error::other)?;
            match service.restore_network() {
                Ok(()) => FIRST,
                Err(_) => (delay * 2).min(MAX),
            }
        } else {
            FIRST
        };
    }
}

#[cfg(unix)]
async fn accept<S: Services + Send + 'static>(
    owner: Owner,
    policy: SafetyPolicy,
    services: Arc<Mutex<S>>,
) -> io::Result<()> {
    use bydlo_ipc::UNIX_SOCKET as SOCKET;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use tokio::net::UnixListener;

    let uid: u32 = owner
        .as_str()
        .parse()
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    match std::fs::symlink_metadata(SOCKET) {
        Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(SOCKET)?,
        Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(SOCKET)?;
    std::fs::set_permissions(SOCKET, std::fs::Permissions::from_mode(0o600))?;
    std::os::unix::fs::chown(SOCKET, Some(uid), None)?;
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let admitted = stream
            .peer_cred()
            .is_ok_and(|cred| owner.admits(&cred.uid().to_string()));
        if !admitted {
            continue;
        }
        let services = Arc::clone(&services);
        tokio::spawn(async move {
            let _ = run(stream, policy, services).await;
        });
    }
}

#[cfg(windows)]
async fn accept<S: Services + Send + 'static>(
    owner: Owner,
    policy: SafetyPolicy,
    services: Arc<Mutex<S>>,
) -> io::Result<()> {
    let sddl = format!("D:P(A;;GA;;;SY)(A;;GRGW;;;{})", owner.as_str());
    let mut first = true;
    loop {
        let server = windows::create_pipe(bydlo_ipc::WINDOWS_PIPE, &sddl, first)?;
        first = false;
        if server.connect().await.is_err() {
            continue;
        }
        if !windows::client_sid(&server).is_ok_and(|sid| owner.admits(&sid)) {
            continue;
        }
        let services = Arc::clone(&services);
        tokio::spawn(async move {
            let _ = run(server, policy, services).await;
        });
    }
}

#[cfg(windows)]
mod windows;

#[cfg(test)]
mod transactions;
#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::Unavailable;
    use bydlo_ipc::{PROTOCOL_VERSION, read_frame};
    use std::ffi::OsString;

    fn policy() -> SafetyPolicy {
        SafetyPolicy::from_sources(|_| None, std::iter::empty::<OsString>())
    }

    async fn exchange(input: Vec<u8>) -> Vec<Response> {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(run(server, policy(), Arc::new(Mutex::new(Unavailable))));
        client.write_all(&input).await.unwrap();
        client.shutdown().await.unwrap();
        let mut output = Vec::new();
        client.read_to_end(&mut output).await.unwrap();
        let _ = task.await.unwrap();
        let mut slice = output.as_slice();
        let mut responses = Vec::new();
        while !slice.is_empty() {
            responses.push(read_frame(&mut slice).unwrap());
        }
        responses
    }

    #[tokio::test]
    async fn frames_flow_in_order_until_the_client_closes() {
        let mut input = encode(&Request::Hello {
            protocol: PROTOCOL_VERSION,
        })
        .unwrap();
        input.extend(encode(&Request::Status {}).unwrap());
        let responses = exchange(input).await;
        assert!(matches!(responses[0], Response::Hello { .. }));
        assert!(matches!(responses[1], Response::Status { .. }));
        assert_eq!(responses.len(), 2);
    }

    #[tokio::test]
    async fn malformed_requests_close_the_connection() {
        let mut input = encode(&Request::Hello {
            protocol: PROTOCOL_VERSION,
        })
        .unwrap();
        input.extend(3u32.to_le_bytes());
        input.extend(b"sh!");
        input.extend(encode(&Request::Status {}).unwrap());
        let responses = exchange(input).await;
        assert_eq!(responses.len(), 2);
        assert_eq!(
            responses[1],
            Response::Refused {
                reason: Refusal::Failed
            }
        );
    }

    #[tokio::test]
    async fn oversized_frames_end_the_connection_without_a_reply() {
        let input = u32::MAX.to_le_bytes().to_vec();
        assert!(exchange(input).await.is_empty());
    }
}
