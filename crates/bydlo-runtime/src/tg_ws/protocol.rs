//! MTProxy client and Telegram transport framing, based on Flowseal v1.12.0 (MIT).
use super::{Error, Result};
use aes::cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};
use zeroize::{Zeroize, Zeroizing};

type Cipher = Ctr128BE<aes::Aes256>;
pub(super) const LIMIT: usize = 4 * 1024 * 1024;
const ABRIDGED: [u8; 4] = [0xef; 4];
const INTERMEDIATE: [u8; 4] = [0xee; 4];
const PADDED: [u8; 4] = [0xdd; 4];

pub(super) struct Direction {
    input: Cipher,
    output: Cipher,
}

pub(super) struct Session {
    pub(super) dc: i16,
    pub(super) test: bool,
    pub(super) init: [u8; 64],
    pub(super) upload: Direction,
    pub(super) download: Direction,
    pub(super) abridged: bool,
    pub(super) padded: bool,
}

fn cipher(init: &[u8; 64], reverse: bool, secret: Option<&[u8; 16]>) -> Result<Cipher> {
    let mut material = Zeroizing::new([0u8; 48]);
    material.copy_from_slice(&init[8..56]);
    if reverse {
        material.reverse();
    }
    let (key, iv) = material.split_at_mut(32);
    if let Some(secret) = secret {
        let mut hash = Sha256::new()
            .chain_update(&*key)
            .chain_update(secret)
            .finalize();
        key.copy_from_slice(&hash);
        hash.zeroize();
    }
    Cipher::new_from_slices(key, iv).map_err(|_| Error::Handshake)
}

fn relay_nonce() -> Result<[u8; 64]> {
    let mut nonce = [0; 64];
    loop {
        getrandom::fill(&mut nonce).map_err(|_| Error::Random)?;
        if nonce[0] != 0xef
            && nonce[4..8] != [0; 4]
            && ![
                *b"HEAD",
                *b"POST",
                *b"GET ",
                *b"OPTI",
                INTERMEDIATE,
                PADDED,
                [0x16, 3, 1, 2],
            ]
            .contains(&[nonce[0], nonce[1], nonce[2], nonce[3]])
        {
            return Ok(nonce);
        }
    }
}

impl Session {
    pub(super) fn accept(client: &[u8; 64], secret: &[u8; 16]) -> Result<Self> {
        let mut decrypt = cipher(client, false, Some(secret))?;
        let mut plain = Zeroizing::new(*client);
        decrypt.apply_keystream(&mut plain[..]);
        let tag = [plain[56], plain[57], plain[58], plain[59]];
        if !matches!(tag, ABRIDGED | INTERMEDIATE | PADDED) {
            return Err(Error::Handshake);
        }
        let id = i16::from_le_bytes([plain[60], plain[61]]);
        let (dc, test) = match id.unsigned_abs() {
            1..=5 | 203 => (id, false),
            10001..=10003 => (id % 10000, true),
            _ => return Err(Error::Handshake),
        };

        let mut init = relay_nonce()?;
        let mut encrypt = cipher(&init, false, None)?;
        // Only the last eight bytes are encrypted on the wire. Both streams consume 64 bytes.
        let mut header = Zeroizing::new(init);
        header[56..60].copy_from_slice(&tag);
        header[60..62].copy_from_slice(&dc.to_le_bytes());
        encrypt.apply_keystream(&mut header[..]);
        init[56..].copy_from_slice(&header[56..]);
        Ok(Self {
            dc,
            test,
            init,
            abridged: tag == ABRIDGED,
            padded: tag == PADDED,
            upload: Direction {
                input: decrypt,
                output: encrypt,
            },
            download: Direction {
                input: cipher(&init, true, None)?,
                output: cipher(client, true, Some(secret))?,
            },
        })
    }
}

impl Direction {
    pub(super) fn translate(&mut self, bytes: &mut [u8]) {
        self.input.apply_keystream(bytes);
        self.output.apply_keystream(bytes);
    }

    pub(super) fn reply(&mut self, bytes: &mut [u8]) {
        self.output.apply_keystream(bytes);
    }

    pub(super) async fn packet(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin),
        abridged: bool,
    ) -> Result<Option<Vec<u8>>> {
        let Some((mut data, _)) = self.plain_packet(reader, abridged).await? else {
            return Ok(None);
        };
        self.output.apply_keystream(&mut data);
        Ok(Some(data))
    }

    // Read exact packet boundaries even if TCP coalesces or fragments messages.
    pub(super) async fn plain_packet(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin),
        abridged: bool,
    ) -> Result<Option<(Vec<u8>, usize)>> {
        let mut header = [0; 4];
        if reader.read(&mut header[..1]).await? == 0 {
            return Ok(None);
        }
        self.input.apply_keystream(&mut header[..1]);
        let (prefix, size) = if abridged && header[0] & 0x7f != 0x7f {
            (1, usize::from(header[0] & 0x7f) * 4)
        } else {
            reader.read_exact(&mut header[1..]).await?;
            self.input.apply_keystream(&mut header[1..]);
            let n = u32::from_le_bytes(header);
            (
                4,
                if abridged {
                    (n >> 8) * 4
                } else {
                    n & 0x7fff_ffff
                } as usize,
            )
        };
        if size == 0 || size > LIMIT - prefix {
            return Err(Error::Packet);
        }
        let mut bytes = vec![0; prefix + size];
        bytes[..prefix].copy_from_slice(&header[..prefix]);
        reader.read_exact(&mut bytes[prefix..]).await?;
        self.input.apply_keystream(&mut bytes[prefix..]);
        Ok(Some((bytes, prefix)))
    }
}
