//! CONNECT-IP over HTTP/2 uses raw IP as the entire DATAGRAM value.
use anyhow::{ensure, Result};
use bytes::{Buf, Bytes, BytesMut};
use octets::{Octets, OctetsMut};

pub(super) fn encode(packet: &[u8]) -> Result<Bytes> {
    let mut header = [0; 5];
    let mut w = OctetsMut::with_slice(&mut header);
    w.put_varint(0)?;
    w.put_varint(packet.len() as u64)?;
    let n = w.off();
    let mut data = BytesMut::with_capacity(n + packet.len());
    data.extend_from_slice(&header[..n]);
    data.extend_from_slice(packet);
    Ok(data.freeze())
}

#[derive(Default)]
pub(super) struct Decoder {
    data: BytesMut,
    skip: usize,
}

impl Decoder {
    pub fn feed(&mut self, chunk: &[u8]) {
        self.data.extend_from_slice(chunk);
    }

    // At most one partial IP packet or header survives between DATA chunks.
    // Unknown payloads are discarded progressively, even across windows.
    pub fn next_packet(&mut self) -> Result<Option<Bytes>> {
        loop {
            let n = self.skip.min(self.data.len());
            self.data.advance(n);
            self.skip -= n;
            let mut r = Octets::with_slice(&self.data);
            let (Ok(kind), Ok(len)) = (r.get_varint(), r.get_varint()) else {
                return Ok(None);
            };
            let header = r.off();
            let cap = if kind == 0 { 65535 } else { 1 << 20 };
            ensure!(len <= cap, "oversized capsule type {kind}, length {len}");
            let len = len as usize;
            if kind != 0 {
                self.data.advance(header);
                self.skip = len;
            } else if r.cap() < len {
                return Ok(None);
            } else {
                self.data.advance(header);
                return Ok(Some(self.data.split_to(len).freeze()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragmented_and_coalesced_capsules() -> Result<()> {
        let mut wire = vec![0x40, 1, 0x40, 3, 1, 2, 3, 9, 0];
        let lengths = [0, 1, 63, 64, 16383, 16384, 65535];
        for len in lengths {
            let encoded = encode(&vec![0x45; len])?;
            assert_eq!(encoded[0], 0);
            assert_eq!(encoded.len(), 1 + octets::varint_len(len as u64) + len);
            wire.extend_from_slice(&encoded);
        }
        assert_eq!(&encode(b"abc")?[..], b"\x00\x03abc");
        for size in [1, 17, wire.len()] {
            let mut decoder = Decoder::default();
            let mut found = Vec::new();
            for chunk in wire.chunks(size) {
                decoder.feed(chunk);
                while let Some(packet) = decoder.next_packet()? {
                    assert!(packet.iter().all(|&v| v == 0x45));
                    found.push(packet.len());
                }
            }
            assert_eq!(found, lengths);
        }
        Ok(())
    }

    #[test]
    fn oversized_capsules_fail_on_header_alone() {
        for header in [
            &[0, 0x80, 1, 0, 1][..],
            &[1, 0x80, 0x10, 0, 1],
            &[0, 255, 255, 255, 255, 255, 255, 255, 255],
        ] {
            let mut decoder = Decoder::default();
            decoder.feed(header);
            assert!(decoder.next_packet().is_err());
        }
    }
}
