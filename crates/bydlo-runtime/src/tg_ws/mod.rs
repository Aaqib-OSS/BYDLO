//! Loopback-only Telegram MTProxy to WebSocket adapter for issue #565.
//! Based on Flowseal tg-ws-proxy v1.12.0, MIT (see THIRD_PARTY_NOTICES.md).
mod protocol;

use crate::safety::{GuardedAction, SafetyError, SafetyPolicy};
use bydlo_core::profile::Secret;
use futures_util::{SinkExt, StreamExt};
use protocol::{LIMIT, Session};
use std::{net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_with_config,
    tungstenite::{Message, client::IntoClientRequest, protocol::WebSocketConfig},
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Error>;
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
const DEADLINE: Duration = Duration::from_secs(10);
const MAX_CLIENTS: usize = 32;

/// Session failures never carry client bytes, keys, URLs or peer error strings.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Refused(#[from] SafetyError),
    #[error("invalid or privileged local port")]
    Port,
    #[error("local socket unavailable")]
    Socket,
    #[error("invalid Telegram handshake")]
    Handshake,
    #[error("invalid Telegram packet length")]
    Packet,
    #[error("random source unavailable")]
    Random,
    #[error("Telegram WebSocket unavailable")]
    Upstream,
    #[error("Telegram session timed out")]
    Timeout,
}

impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::Socket
    }
}

/// Only a non-privileged IPv4 loopback address can be bound.
/// Port zero asks the OS to choose an available port.
#[allow(missing_debug_implementations)] // Contains the MTProxy key.
pub struct TgWsProxy {
    listener: TcpListener,
    secret: Arc<Secret<Zeroizing<[u8; 16]>>>,
}

fn local_address(policy: &SafetyPolicy, port: u16) -> Result<(Ipv4Addr, u16)> {
    policy.ensure_allowed(GuardedAction::StartEngine)?;
    if (1..1024).contains(&port) {
        return Err(Error::Port);
    }
    Ok((Ipv4Addr::LOCALHOST, port))
}

fn telegram_link(port: u16, key: &[u8; 16]) -> Secret<Zeroizing<String>> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut link = Zeroizing::new(format!("tg://proxy?server=127.0.0.1&port={port}&secret=dd"));
    link.reserve(32);
    for byte in key {
        link.push(HEX[usize::from(byte >> 4)] as char);
        link.push(HEX[usize::from(byte & 15)] as char);
    }
    Secret::new(link)
}

impl TgWsProxy {
    /// Generate a fresh per-installation key for the secret store.
    pub fn generate_secret() -> Result<Secret<Zeroizing<[u8; 16]>>> {
        let mut key = Zeroizing::new([0; 16]);
        getrandom::fill(&mut *key).map_err(|_| Error::Random)?;
        Ok(Secret::new(key))
    }

    pub async fn bind(
        policy: &SafetyPolicy,
        port: u16,
        secret: Secret<Zeroizing<[u8; 16]>>,
    ) -> Result<Self> {
        SafetyPolicy::from_process().ensure_allowed(GuardedAction::StartEngine)?;
        let listener = TcpListener::bind(local_address(policy, port)?).await?;
        Ok(Self {
            listener,
            secret: Arc::new(secret),
        })
    }

    pub fn port(&self) -> Result<u16> {
        Ok(self.listener.local_addr()?.port())
    }

    /// For an explicit "Open in Telegram" action only. Never log this URI.
    pub fn link(&self) -> Result<Secret<Zeroizing<String>>> {
        Ok(telegram_link(self.port()?, self.secret.expose()))
    }

    /// Serve until shutdown. The supervisor receives sanitized failures for individual
    /// connections. The journal callback records only the Telegram host before dialing.
    pub async fn serve(
        self,
        shutdown: impl Future<Output = ()>,
        journal: impl Fn(&str) + Send + Sync + 'static,
        mut on_error: impl FnMut(Error),
    ) -> Result<()> {
        let mut tasks = JoinSet::new();
        let journal = Arc::new(journal);
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => break,
                Some(done) = tasks.join_next(), if !tasks.is_empty() => match done {
                    Ok(Ok(())) => {},
                    Ok(Err(e)) => on_error(e),
                    Err(_) => on_error(Error::Socket),
                },
                incoming = self.listener.accept(), if tasks.len() < MAX_CLIENTS => {
                    let (client, _) = incoming?;
                    let key = Arc::clone(&self.secret);
                    let log = Arc::clone(&journal);
                    tasks.spawn(async move { handle(client, key.expose(), &*log).await });
                }
            }
        }
        drop(self.listener);
        tasks.shutdown().await;
        Ok(())
    }
}

fn endpoints(session: &Session) -> impl Iterator<Item = String> {
    let dc = match session.dc.unsigned_abs() {
        203 => 2,
        n => n,
    };
    let media = (session.dc < 0).then(|| format!("kws{dc}-1.web.telegram.org"));
    media
        .into_iter()
        .chain(std::iter::once(format!("kws{dc}.web.telegram.org")))
}

fn request(
    host: &str,
    test: bool,
) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request> {
    let path = if test { "apiws_test" } else { "apiws" };
    let mut request = format!("wss://{host}/{path}")
        .into_client_request()
        .map_err(|_| Error::Upstream)?;
    request.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        "binary".parse().map_err(|_| Error::Upstream)?,
    );
    Ok(request)
}

async fn connect(session: &Session, journal: &impl Fn(&str)) -> Result<Socket> {
    for host in endpoints(session) {
        let request = request(&host, session.test)?;
        let config = WebSocketConfig::default()
            .max_frame_size(Some(LIMIT))
            .max_message_size(Some(LIMIT));
        journal(&host);
        if let Ok(Ok((ws, _))) = timeout(
            DEADLINE,
            connect_async_with_config(request, Some(config), true),
        )
        .await
        {
            return Ok(ws);
        }
    }
    Err(Error::Upstream)
}

async fn handle(mut client: TcpStream, key: &[u8; 16], journal: &impl Fn(&str)) -> Result<()> {
    let mut init = Zeroizing::new([0; 64]);
    timeout(DEADLINE, client.read_exact(&mut init[..]))
        .await
        .map_err(|_| Error::Timeout)??;
    let session = Session::accept(&init, key)?;
    let socket = connect(&session, journal).await?;
    bridge(client, socket, session).await
}

async fn bridge<C, W>(client: C, mut ws: WebSocketStream<W>, mut session: Session) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    W: AsyncRead + AsyncWrite + Unpin,
{
    timeout(DEADLINE, ws.send(Message::binary(session.init.to_vec())))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Upstream)?;
    let (mut reader, mut writer) = tokio::io::split(client);
    let (mut sink, mut source) = ws.split();
    // Keep the packet reader alive while replies arrive, including partial headers.
    let upload = async {
        while let Some(packet) = session.upload.packet(&mut reader, session.abridged).await? {
            sink.send(Message::binary(packet))
                .await
                .map_err(|_| Error::Upstream)?;
        }
        Ok(())
    };
    let download = async {
        while let Some(message) = source.next().await {
            match message.map_err(|_| Error::Upstream)? {
                Message::Binary(data) => {
                    let mut reply = data.to_vec();
                    session.download.translate(&mut reply);
                    writer.write_all(&reply).await?;
                }
                Message::Close(_) => break,
                Message::Ping(_) | Message::Pong(_) => continue,
                _ => return Err(Error::Upstream),
            }
        }
        Ok(())
    };
    tokio::select! {
        result = upload => result,
        result = download => result,
    }
}

#[cfg(test)]
mod tests;
