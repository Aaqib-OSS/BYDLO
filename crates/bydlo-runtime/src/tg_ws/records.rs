//! Telegram's ee transport. These records are not a replacement for TLS encryption.
use super::*;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::{
    collections::HashMap,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;

/// Allowed distance between the client timestamp and local time, in seconds.
const SKEW: u64 = 120;
/// Live handshakes remembered at once; a full cache rejects new ones.
const CAPACITY: usize = 4096;

/// Seen handshakes, keyed by the authenticated 28 bytes of the client random.
///
/// The last 4 bytes carry the timestamp XOR-ed with the HMAC and are not covered by it,
/// so a replay can rewrite them freely. Neither the key nor the expiry depends on them:
/// an entry lives for the whole acceptance window counted from when it was received.
#[derive(Default)]
pub(super) struct Replay(Mutex<HashMap<[u8; 28], u64>>);

fn mac(key: &[u8; 16]) -> Result<Hmac<Sha256>> {
    Hmac::new_from_slice(key).map_err(|_| Error::Handshake)
}

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Handshake)?
        .as_secs())
}

impl Replay {
    pub(super) async fn verify(
        &self,
        hello: &mut [u8],
        key: &[u8; 16],
        time: u64,
    ) -> Result<[u8; 32]> {
        if hello.len() < 76 || hello[0] != 22 || hello[5] != 1 || hello[43] != 32 {
            return Err(Error::Handshake);
        }
        let mut random = [0; 32];
        random.copy_from_slice(&hello[11..43]);
        hello[11..43].fill(0);
        let mut hash = mac(key)?;
        hash.update(hello);
        let digest = hash.clone().finalize().into_bytes();
        hash.verify_truncated_left(&random[..28])
            .map_err(|_| Error::Handshake)?;
        let timestamp =
            u32::from_le_bytes(std::array::from_fn(|i| random[28 + i] ^ digest[28 + i])) as u64;
        if timestamp.abs_diff(time) > SKEW {
            return Err(Error::Handshake);
        }
        let mut seen = [0; 28];
        seen.copy_from_slice(&random[..28]);
        let mut cache = self.0.lock().await;
        cache.retain(|_, until| *until >= time);
        if cache.len() >= CAPACITY || cache.contains_key(&seen) {
            return Err(Error::Handshake);
        }
        cache.insert(seen, time + 2 * SKEW);
        Ok(random)
    }
}

fn record(out: &mut Vec<u8>, kind: u8, body: &[u8]) {
    out.extend([kind, 3, 3]);
    out.extend((body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

fn response(key: &[u8; 16], random: &[u8; 32], hello: &[u8]) -> Result<Vec<u8>> {
    let mut body = vec![3, 3];
    body.extend([0; 32]);
    body.extend_from_slice(&hello[43..76]);
    let offered = hello
        .get(76..78)
        .and_then(|n| hello.get(78..78 + usize::from(u16::from_be_bytes([n[0], n[1]]))))
        .unwrap_or_default();
    let cipher = [1, 3, 2]
        .into_iter()
        .find(|n| offered.as_chunks::<2>().0.contains(&[19, *n]))
        .unwrap_or(1);
    body.extend([
        19, cipher, 0, 0, 46, 0, 43, 0, 2, 3, 4, 0, 51, 0, 36, 0, 29, 0, 32,
    ]);
    let mut share = [0; 32];
    getrandom::fill(&mut share).map_err(|_| Error::Random)?;
    share[31] &= 127;
    body.extend(share);
    let mut msg = vec![2, 0];
    msg.extend((body.len() as u16).to_be_bytes());
    msg.extend(body);
    let mut out = Vec::new();
    record(&mut out, 22, &msg);
    record(&mut out, 20, &[1]);
    let mut padding = [0; 1024];
    getrandom::fill(&mut padding).map_err(|_| Error::Random)?;
    record(&mut out, 23, &padding);
    let mut hash = mac(key)?;
    hash.update(random);
    hash.update(&out);
    out[11..43].copy_from_slice(&hash.finalize().into_bytes());
    Ok(out)
}

async fn read_record(reader: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    let mut header = [0; 5];
    reader.read_exact(&mut header).await?;
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if !(1..=16384).contains(&len) || header[1] != 3 {
        return Err(Error::Handshake);
    }
    let mut data = header.to_vec();
    data.resize(len + 5, 0);
    reader.read_exact(&mut data[5..]).await?;
    Ok(data)
}

pub(super) async fn handshake(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    key: &[u8; 16],
    cache: &Replay,
) -> Result<()> {
    let mut hello = read_record(stream).await?;
    let random = cache.verify(&mut hello, key, now()?).await?;
    stream.write_all(&response(key, &random, &hello)?).await?;
    Ok(())
}

pub(super) async fn pump<C: AsyncRead + AsyncWrite + Unpin>(
    stream: C,
    pipe: tokio::io::DuplexStream,
) -> Result<()> {
    let (mut rx, mut tx) = tokio::io::split(stream);
    let (mut outgoing, mut incoming) = tokio::io::split(pipe);
    let decode = async {
        loop {
            let data = read_record(&mut rx).await?;
            match data[0] {
                20 if data[5..] == [1] => continue,
                23 => incoming.write_all(&data[5..]).await?,
                _ => return Err(Error::Handshake),
            }
        }
    };
    let encode = async {
        let mut buffer = vec![0; 16384];
        loop {
            let n = outgoing.read(&mut buffer).await?;
            if n == 0 {
                return Ok(());
            }
            let mut packet = Vec::with_capacity(n + 5);
            record(&mut packet, 23, &buffer[..n]);
            tx.write_all(&packet).await?;
        }
    };
    tokio::select! {
        result = decode => result,
        result = encode => result,
    }
}
