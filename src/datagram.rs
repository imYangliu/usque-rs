//! CONNECT-IP framing with space for the stream and context IDs before the
//! TUN payload. quiche takes ownership until it consumes or drops a datagram.
use bytes::Bytes;
use std::cell::RefCell;

const HEADROOM: usize = 9; // up to 8 bytes for quarter stream ID plus context 0
const POOL_LIMIT: usize = 64;
const MAX_RETAINED: usize = 4096;

thread_local! {
    static POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

pub(crate) struct Prefix {
    bytes: [u8; HEADROOM],
    len: usize,
}

impl Prefix {
    pub fn new(flow: u64) -> anyhow::Result<Self> {
        let mut bytes = [0; HEADROOM];
        let mut writer = octets::OctetsMut::with_slice(&mut bytes);
        writer.put_varint(flow)?;
        writer.put_varint(0)?;
        let len = writer.off();
        Ok(Self { bytes, len })
    }

    pub fn ip_limit(&self, limit: usize) -> usize {
        limit.saturating_sub(self.len)
    }
}

pub(crate) struct Datagram {
    data: Vec<u8>,
    start: usize,
    end: usize,
}

impl Datagram {
    pub fn for_tun(mtu: usize) -> Self {
        let size = HEADROOM + mtu + 1; // one extra byte to detect truncation
        let mut data = POOL.with(|p| p.borrow_mut().pop()).unwrap_or_default();
        data.resize(size, 0);
        Self {
            data,
            start: HEADROOM,
            end: size,
        }
    }

    pub fn payload_mut(&mut self) -> &mut [u8] {
        &mut self.data[HEADROOM..self.end]
    }

    /// Commit only the bytes written by the device. Never forward spare
    /// capacity or a previous packet's tail when reusing a pooled buffer.
    pub fn set_payload_len(&mut self, len: usize) {
        debug_assert!(len <= self.end - HEADROOM);
        self.end = HEADROOM + len;
    }

    pub fn finish(&mut self, prefix: &Prefix, size: usize) {
        self.start = HEADROOM - prefix.len;
        self.set_payload_len(size);
        self.data[self.start..HEADROOM].copy_from_slice(&prefix.bytes[..prefix.len]);
    }
}

impl Drop for Datagram {
    fn drop(&mut self) {
        // Only cache MTU-sized outbound buffers. Received datagrams are
        // allocated by quiche and may have arbitrary lengths.
        if self.end < self.data.len() && self.data.capacity() <= MAX_RETAINED {
            let _ = POOL.try_with(|pool| {
                let mut pool = pool.borrow_mut();
                if pool.len() < POOL_LIMIT {
                    pool.push(std::mem::take(&mut self.data));
                }
            });
        }
    }
}

impl AsRef<[u8]> for Datagram {
    fn as_ref(&self) -> &[u8] {
        &self.data[self.start..self.end]
    }
}

impl From<Vec<u8>> for Datagram {
    fn from(data: Vec<u8>) -> Self {
        Self {
            start: 0,
            end: data.len(),
            data,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub(crate) struct Buffers;
impl quiche::BufFactory for Buffers {
    type Buf = Bytes;
    type DgramBuf = Datagram;

    fn buf_from_slice(buf: &[u8]) -> Bytes {
        Bytes::copy_from_slice(buf)
    }
    fn dgram_buf_from_slice(buf: &[u8]) -> Datagram {
        buf.to_vec().into()
    }
}
/// Parse an H3 datagram: `varint(flow_id)` + `varint(context_id)` + IP packet
/// Returns the IP payload slice if `flow_id` matches and `context_id` == 0.
pub(crate) fn parse_datagram(dgram: &[u8], expected_flow_id: u64) -> Option<&[u8]> {
    let mut b = octets::Octets::with_slice(dgram);

    let fid = b.get_varint().ok()?;
    if fid != expected_flow_id {
        return None;
    }

    let ctx_id = b.get_varint().ok()?;
    if ctx_id != 0 {
        return None;
    }

    let off = b.off();
    if off >= dgram.len() {
        return None;
    }

    Some(&dgram[off..])
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- parse_datagram tests ----

    fn encode_varint(val: u64) -> Vec<u8> {
        let mut tmp = [0u8; 8];
        let mut b = octets::OctetsMut::with_slice(&mut tmp);
        b.put_varint(val).unwrap();
        let len = b.off();
        tmp[..len].to_vec()
    }

    fn make_datagram(flow_id: u64, context_id: u64, payload: &[u8]) -> Vec<u8> {
        let mut dgram = Vec::new();
        dgram.extend_from_slice(&encode_varint(flow_id));
        dgram.extend_from_slice(&encode_varint(context_id));
        dgram.extend_from_slice(payload);
        dgram
    }

    #[test]
    fn parse_datagram_valid() {
        let payload = b"hello world";
        let dgram = make_datagram(0, 0, payload);
        let result = parse_datagram(&dgram, 0);
        assert_eq!(result, Some(payload.as_ref()));
    }

    #[test]
    fn parse_datagram_flow_id_mismatch() {
        let dgram = make_datagram(1, 0, b"data");
        assert_eq!(parse_datagram(&dgram, 0), None);
    }

    #[test]
    fn parse_datagram_nonzero_context() {
        let dgram = make_datagram(0, 1, b"data");
        assert_eq!(parse_datagram(&dgram, 0), None);
    }

    #[test]
    fn parse_datagram_empty_payload() {
        let dgram = make_datagram(0, 0, b"");
        // Empty payload means off == dgram.len(), should return None
        assert_eq!(parse_datagram(&dgram, 0), None);
    }

    #[test]
    fn parse_datagram_large_flow_id() {
        // flow_id that requires 4-byte varint encoding
        let flow_id = 16384;
        let payload = vec![0xABu8; 1300];
        let dgram = make_datagram(flow_id, 0, &payload);
        let result = parse_datagram(&dgram, flow_id);
        assert_eq!(result, Some(payload.as_ref()));
    }

    #[test]
    fn parse_datagram_truncated() {
        // Just a single byte - can't even decode flow_id
        let dgram = vec![0xFF];
        assert_eq!(parse_datagram(&dgram, 0), None);
    }

    #[test]
    fn variable_flow_prefix_counts_against_the_quic_limit() {
        for (flow, mtu) in [(0, 1298), (64, 1297), (16_384, 1295), (1 << 30, 1291)] {
            let prefix = Prefix::new(flow).unwrap();
            assert_eq!(prefix.ip_limit(1300), mtu);
            assert_eq!(prefix.ip_limit(1), 0);
            let mut frame = Datagram::for_tun(1500);
            frame.payload_mut()[..3].copy_from_slice(b"abc");
            frame.finish(&prefix, 3);
            assert_eq!(
                parse_datagram(frame.as_ref(), flow),
                Some(b"abc".as_slice())
            );
        }
    }
}
