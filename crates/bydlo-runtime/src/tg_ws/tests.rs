use super::*;
use aes::cipher::{KeyIvInit, StreamCipher};
use tokio::io::duplex;
use tokio_tungstenite::tungstenite::protocol::Role;

// Independent OpenSSL AES-256-CTR vectors for the v1.12.0 client handshake.
// Synthetic bytes 1..=64, tag at 56, signed LE DC at 60 and a repeated test key.
const KEY: [u8; 16] = [0x42; 16];
const PADDED: [u8; 8] = [111, 53, 25, 65, 164, 76, 170, 211];
const INTERMEDIATE: [u8; 8] = [92, 6, 42, 114, 145, 179, 170, 211];
const SHORT: [u8; 8] = [93, 7, 43, 115, 75, 148, 170, 211];

fn header(tail: [u8; 8]) -> [u8; 64] {
    let mut init = std::array::from_fn(|n| n as u8 + 1);
    init[56..].copy_from_slice(&tail);
    init
}

#[test]
fn credentials_and_destinations() -> Result<()> {
    assert!(matches!(
        Session::accept(&header(PADDED), &[0; 16]),
        Err(Error::Handshake)
    ));
    let mut bad = header(PADDED);
    bad[60] ^= 0x80;
    assert!(matches!(Session::accept(&bad, &KEY), Err(Error::Handshake)));
    let media = Session::accept(&header(PADDED), &KEY)?;
    assert_eq!(media.dc, -2);
    assert_eq!(
        endpoints(&media).collect::<Vec<_>>(),
        ["kws2-1.web.telegram.org", "kws2.web.telegram.org"]
    );
    let regular = Session::accept(&header(INTERMEDIATE), &KEY)?;
    assert_eq!(regular.dc, 203);
    assert_eq!(
        endpoints(&regular).collect::<Vec<_>>(),
        ["kws2.web.telegram.org"]
    );
    Ok(())
}

#[tokio::test]
async fn intermediate_preserves_length_and_payload() -> Result<()> {
    let mut s = Session::accept(&header(INTERMEDIATE), &KEY)?;
    let mut bytes = &[145, 219, 0, 196, 242, 103, 213, 100][..];
    let mut packet = s
        .upload
        .packet(&mut bytes, s.abridged)
        .await?
        .ok_or(Error::Packet)?;
    let mut decode = relay_cipher(&s.init[8..56]);
    decode.apply_keystream(&mut [0; 64]);
    decode.apply_keystream(&mut packet);
    assert_eq!(packet, [4, 0, 0, 0, 9, 8, 7, 6]);
    Ok(())
}

#[test]
fn websocket_handshake_is_binary_and_contains_no_credentials() -> Result<()> {
    for (test, path) in [(true, "/apiws_test"), (false, "/apiws")] {
        let req = request("example.com", test)?;
        assert_eq!(req.uri().scheme_str(), Some("wss"));
        assert_eq!(req.uri().path(), path);
        assert!(req.uri().query().is_none());
        assert_eq!(req.headers()["Sec-WebSocket-Protocol"], "binary");
        assert!(!req.headers().contains_key("Authorization"));
    }
    Ok(())
}

#[tokio::test]
async fn rejects_large_length_before_allocating() -> Result<()> {
    let mut s = Session::accept(&header(INTERMEDIATE), &KEY)?;
    let mut bytes = &[149, 219, 128, 196][..];
    assert!(matches!(
        s.upload.packet(&mut bytes, false).await,
        Err(Error::Packet)
    ));
    Ok(())
}

type Aes = ctr::Ctr128BE<aes::Aes256>;
fn relay_cipher(material: &[u8]) -> Aes {
    Aes::new((&material[..32]).into(), (&material[32..]).into())
}

#[tokio::test]
async fn abridged_short_extended_and_quick_ack() -> Result<()> {
    let mut s = Session::accept(&header(SHORT), &KEY)?;
    assert!(s.test && s.abridged && s.dc == 1);
    let mut bytes = &[20, 218, 2, 199, 255, 144, 211, 98, 101, 139, 172, 103, 4][..];
    let mut decode = relay_cipher(&s.init[8..56]);
    decode.apply_keystream(&mut [0; 64]);
    for expected in [&[129, 1, 2, 3, 4][..], &[255, 1, 0, 0, 5, 6, 7, 8]] {
        let mut packet = s
            .upload
            .packet(&mut bytes, s.abridged)
            .await?
            .ok_or(Error::Packet)?;
        decode.apply_keystream(&mut packet);
        assert_eq!(packet, expected);
    }
    assert!(bytes.is_empty());
    assert!(s.upload.packet(&mut bytes, true).await?.is_none());
    Ok(())
}

#[test]
fn policy_and_local_address_are_checked_without_binding() -> Result<()> {
    let policy = SafetyPolicy::from_sources(|_| None, std::iter::empty::<&str>());
    let locked = SafetyPolicy::from_sources(
        |key| (key == crate::safety::SAFE_DEV_VAR).then(|| "1".into()),
        std::iter::empty::<&str>(),
    );
    assert!(matches!(local_address(&locked, 0), Err(Error::Refused(_))));
    assert!(matches!(local_address(&policy, 443), Err(Error::Port)));
    assert_eq!(local_address(&policy, 0)?, (Ipv4Addr::LOCALHOST, 0));
    assert!(matches!(
        local_address(&policy.with_saved_mock(true), 5555),
        Err(Error::Refused(_))
    ));
    Ok(())
}

#[test]
fn link_uses_the_bound_port_and_padded_secret() {
    let link = telegram_link(41234, &[0x0b; 16]);
    assert!(
        link.expose()
            .starts_with("tg://proxy?server=127.0.0.1&port=41234&secret=dd")
    );
    assert!(link.expose().ends_with(&"0b".repeat(16)));
}

#[tokio::test]
async fn full_duplex_bridge_uses_only_in_memory_streams() -> Result<()> {
    let (mut app, proxy) = duplex(32);
    let (local, remote) = duplex(256);
    let ws = WebSocketStream::from_raw_socket(local, Role::Client, None).await;
    let mut peer = WebSocketStream::from_raw_socket(remote, Role::Server, None).await;
    let session = Session::accept(&header(PADDED), &KEY)?;
    let exercise = async {
        let Some(Ok(Message::Binary(init))) = peer.next().await else {
            panic!("expected init")
        };
        assert_eq!(init.len(), 64);
        let mut input = relay_cipher(&init[8..56]);
        let mut output = relay_cipher(&init[8..56].iter().rev().copied().collect::<Vec<_>>());
        let mut decoded = init.to_vec();
        input.apply_keystream(&mut decoded);
        assert_eq!(&decoded[56..62], &[0xdd, 0xdd, 0xdd, 0xdd, 254, 255]);
        // Interrupt an incomplete client header with an upstream reply.
        app.write_all(&[145, 219]).await?;
        let mut reply = [1, 2, 3, 4];
        output.apply_keystream(&mut reply);
        peer.send(Message::binary(reply.to_vec()))
            .await
            .map_err(|_| Error::Upstream)?;
        let mut received = [0; 4];
        app.read_exact(&mut received).await?;
        assert_eq!(received, [191, 150, 123, 123]);
        app.write_all(&[
            0, 68, 250, 109, 209, 102, 97, 142, 170, 96, 9, 127, 220, 243,
        ])
        .await?;
        for expected in [[4, 0, 0, 128, 1, 2, 3, 4], [4, 0, 0, 0, 5, 6, 7, 8]] {
            let Some(Ok(Message::Binary(packet))) = peer.next().await else {
                panic!("missing packet")
            };
            let mut bytes = packet.to_vec();
            input.apply_keystream(&mut bytes);
            assert_eq!(bytes, expected);
        }
        peer.close(None).await.map_err(|_| Error::Upstream)?;
        // Keep the local end alive until the proxy observes the close.
        assert_eq!(app.read(&mut received).await?, 0);
        Ok::<(), Error>(())
    };
    timeout(Duration::from_secs(3), async {
        tokio::try_join!(bridge(proxy, ws, session), exercise)
    })
    .await
    .map_err(|_| Error::Timeout)??;
    Ok(())
}
