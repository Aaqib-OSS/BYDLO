//! Native MTProto request bodies over a shared HTTP/2 client for media DCs.
use super::*;
use std::sync::atomic::Ordering::Relaxed;
use tokio::sync::mpsc;

pub(super) fn body(mut packet: Vec<u8>, prefix: usize, padded: bool) -> Result<Vec<u8>> {
    if packet.len() < prefix + 24 {
        return Err(Error::Packet);
    }
    packet.drain(..prefix);
    if padded {
        let (size, max_pad) = if packet[..8] == [0; 8] {
            let len = u32::from_le_bytes([packet[16], packet[17], packet[18], packet[19]]);
            (20usize.checked_add(len as usize).ok_or(Error::Packet)?, 256)
        } else {
            (24 + (packet.len() - 24) / 16 * 16, 15)
        };
        if size < 24 || size > packet.len() || packet.len() - size > max_pad {
            return Err(Error::Packet);
        }
        packet.truncate(size);
    }
    if !packet.len().is_multiple_of(4) {
        return Err(Error::Packet);
    }
    Ok(packet)
}

pub(super) fn frame(bytes: &[u8], abridged: bool, padded: bool) -> Result<Vec<u8>> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) || bytes.len() > LIMIT {
        return Err(Error::Packet);
    }
    let mut frame = Vec::with_capacity(bytes.len() + 7);
    let mut extra = [0; 4];
    if padded {
        getrandom::fill(&mut extra).map_err(|_| Error::Random)?
    }
    let count = usize::from(extra[0] & 3);
    if abridged {
        let words = bytes.len() / 4;
        if words < 127 {
            frame.push(words as u8)
        } else {
            frame.push(127);
            frame.extend_from_slice(&(words as u32).to_le_bytes()[..3]);
        }
    } else {
        frame.extend(((bytes.len() + count) as u32).to_le_bytes())
    }
    frame.extend_from_slice(bytes);
    frame.extend_from_slice(&extra[1..1 + count]);
    Ok(frame)
}

async fn post(router: &Router, host: &str, body: Vec<u8>) -> Result<Vec<u8>> {
    (router.log)(host);
    router.stats.requests.fetch_add(1, Relaxed);
    let mut response = router
        .http
        .post(format!("https://{host}/api"))
        .header("content-type", "application/octet-stream")
        .header("accept-encoding", "identity")
        .body(body)
        .send()
        .await
        .map_err(|_| Error::Upstream)?;
    if response.version() != reqwest::Version::HTTP_2
        || response.status() != 200
        || response
            .headers()
            .get("content-type")
            .is_some_and(|s| s.as_bytes().starts_with(b"text/html"))
    {
        return Err(Error::Upstream);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Upstream)? {
        if bytes.len() + chunk.len() > LIMIT {
            return Err(Error::Packet);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub(super) async fn bridge<C: AsyncRead + AsyncWrite + Unpin>(
    client: C,
    s: Session,
    router: &Router,
    host: &str,
) -> Result<()> {
    exchange(client, s, &router.stats, |packet| async move {
        let result = post(router, host, packet).await;
        // A cancelled future or a client-side read/write failure never reaches this path.
        if result.is_err() {
            router.failed_post(host).await;
        }
        result
    })
    .await
}

async fn exchange<C, F>(
    client: C,
    mut s: Session,
    stats: &Stats,
    send: impl Fn(Vec<u8>) -> F,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    F: Future<Output = Result<Vec<u8>>>,
{
    let (mut reader, mut writer) = tokio::io::split(client);
    let (tx, rx) = mpsc::channel(2);
    let upload = async move {
        while let Some((data, prefix)) = s.upload.plain_packet(&mut reader, s.abridged).await? {
            let packet = body(data, prefix, s.padded)?;
            stats.bytes_up.fetch_add(packet.len() as u64, Relaxed);
            tx.send(packet).await.map_err(|_| Error::Upstream)?;
        }
        Ok::<(), Error>(())
    };
    let replies = futures_util::stream::unfold(rx, |mut queue| async move {
        queue.recv().await.map(|data| (data, queue))
    })
    .map(send)
    .buffer_unordered(8);
    let download = async {
        tokio::pin!(replies);
        while let Some(reply) = replies.next().await {
            let mut bytes = frame(&reply?, s.abridged, s.padded)?;
            s.download.reply(&mut bytes);
            writer.write_all(&bytes).await?;
            stats.bytes_down.fetch_add(bytes.len() as u64, Relaxed);
        }
        Ok(())
    };
    tokio::try_join!(upload, download)?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_exchange_forwards_only_the_mtproto_body() -> Result<()> {
        let mut header = std::array::from_fn(|i| i as u8 + 1);
        header[56..].copy_from_slice(&[92, 6, 42, 114, 145, 179, 170, 211]);
        let session = Session::accept(&header, &[0x42; 16])?;
        let (mut client, proxy) = tokio::io::duplex(128);
        client
            .write_all(&[
                141, 219, 0, 196, 242, 102, 219, 107, 108, 135, 163, 105, 5, 112, 210, 242, 122,
                108, 163, 15, 253, 96, 62, 42, 54, 26, 92, 207,
            ])
            .await?;
        client.shutdown().await?;
        let stats = Stats::default();
        exchange(proxy, session, &stats, |packet| async move {
            assert_eq!(packet, [9; 24]);
            Ok(vec![0; 4])
        })
        .await?;
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await?;
        assert_eq!(answer.len(), 8);
        assert_eq!(&answer[..4], &[186, 148, 120, 127]);
        assert_eq!(stats.bytes_up.load(Relaxed), 24);
        Ok(())
    }
}
