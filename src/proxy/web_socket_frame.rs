//! RFC 6455 WebSocket wire-frame decoder and encoder from proxy.WebSocketFrame.

use std::{
    collections::hash_map::RandomState,
    hash::{BuildHasher, Hasher},
    io::{self, Read},
    time::{SystemTime, UNIX_EPOCH},
};

pub const MAX_PAYLOAD: usize = 64 << 20;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WebSocketFrame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

impl WebSocketFrame {
    pub fn read(reader: &mut impl Read) -> io::Result<Option<Self>> {
        let mut first = [0u8; 1];
        match reader.read(&mut first)? {
            0 => return Ok(None),
            _ => {}
        }
        let b0 = first[0];
        let b1 = read_byte(reader)?;
        let fin = (b0 & 0x80) != 0;
        let opcode = b0 & 0x0F;
        let masked = (b1 & 0x80) != 0;
        let mut len = u64::from(b1 & 0x7F);
        if len == 126 {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext)?;
            len = u64::from(u16::from_be_bytes(ext));
        } else if len == 127 {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext)?;
            len = u64::from_be_bytes(ext);
        }
        if len > MAX_PAYLOAD as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("frame too large: it declares {len} bytes"),
            ));
        }
        let mut mask = [0u8; 4];
        if masked {
            reader.read_exact(&mut mask)?;
        }
        let mut payload = vec![0u8; len as usize];
        reader.read_exact(&mut payload)?;
        if masked {
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[i & 3];
            }
        }
        Ok(Some(Self {
            fin,
            opcode,
            payload,
        }))
    }

    pub fn encode(fin: bool, opcode: u8, payload: &[u8], mask: bool) -> Vec<u8> {
        let key = if mask {
            let mut hasher = RandomState::new().build_hasher();
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            hasher.write_u128(now);
            hasher.write_usize(payload.len());
            Some((hasher.finish() as u32).to_be_bytes())
        } else {
            None
        };
        Self::encode_with_mask(fin, opcode, payload, key)
    }

    pub fn encode_with_mask(
        fin: bool,
        opcode: u8,
        payload: &[u8],
        mask_key: Option<[u8; 4]>,
    ) -> Vec<u8> {
        let masked = mask_key.is_some();
        let len = payload.len();
        let mut out = Vec::with_capacity(len + 14);
        out.push((if fin { 0x80 } else { 0 }) | (opcode & 0x0F));
        let len_code = if len < 126 {
            len as u8
        } else if len <= 0xFFFF {
            126
        } else {
            127
        };
        out.push((if masked { 0x80 } else { 0 }) | len_code);
        if len_code == 126 {
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else if len_code == 127 {
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
        if let Some(key) = mask_key {
            out.extend_from_slice(&key);
            for (i, &b) in payload.iter().enumerate() {
                out.push(b ^ key[i & 3]);
            }
        } else {
            out.extend_from_slice(payload);
        }
        out
    }
}

fn read_byte(reader: &mut impl Read) -> io::Result<u8> {
    let mut b = [0u8; 1];
    reader.read_exact(&mut b).map_err(|err| {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected end of WebSocket stream",
            )
        } else {
            err
        }
    })?;
    Ok(b[0])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn round_trip(payload: &[u8], mask: bool) -> Vec<u8> {
        let wire = WebSocketFrame::encode(true, 1, payload, mask);
        let frame = WebSocketFrame::read(&mut Cursor::new(wire))
            .unwrap()
            .expect("frame read back");
        frame.payload
    }

    #[test]
    fn frame_codec_round_trips_masked_unmasked_lengths_and_rejects_oversized() {
        // Port of WebSocketFrameTest
        assert_eq!(round_trip(b"hello websocket", true), b"hello websocket");
        assert_eq!(round_trip(b"server says hi", false), b"server says hi");

        let medium: Vec<u8> = (0..1000).map(|i| (i & 0xFF) as u8).collect();
        let large: Vec<u8> = (0..70_000).map(|i| ((i * 7) & 0xFF) as u8).collect();
        assert_eq!(round_trip(&medium, true), medium);
        assert_eq!(round_trip(&large, false), large);

        let wire = WebSocketFrame::encode(true, 1, b"secret", true);
        assert!(!wire.windows(6).any(|w| w == b"secret"));

        // Payload limit > 64 MiB is rejected cleanly
        let mut too_big = [0u8; 10];
        too_big[0] = 0x82;
        too_big[1] = 127;
        too_big[2..10].copy_from_slice(&((MAX_PAYLOAD as u64) + 1).to_be_bytes());
        assert!(WebSocketFrame::read(&mut Cursor::new(too_big)).is_err());
    }
}
