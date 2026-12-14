//! Both device types transfer one IP packet at a time. Only native TUN
//! needs a caller-supplied read buffer. The virtual device already owns it.
use super::{Datagram, DeviceError, PendingPacket};
use anyhow::Result;
use std::{
    future::poll_fn,
    io,
    pin::Pin,
    task::{ready, Context, Poll},
    time::Instant,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(super) trait Device {
    fn writer(&mut self) -> &mut (impl AsyncWrite + Unpin);
    fn poll_packet(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Datagram>>;
}

pub(super) struct Native<'a, D> {
    dev: &'a mut D,
    mtu: usize,
    // Retain the allocation when another select branch wins.
    next: Option<Datagram>,
}

impl<'a, D> Native<'a, D> {
    pub(super) fn new(dev: &'a mut D, mtu: usize) -> Self {
        Self {
            dev,
            mtu,
            next: None,
        }
    }
}

impl<D: AsyncRead + AsyncWrite + Unpin> Device for Native<'_, D> {
    fn writer(&mut self) -> &mut (impl AsyncWrite + Unpin) {
        self.dev
    }

    fn poll_packet(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Datagram>> {
        let frame = self.next.get_or_insert_with(|| Datagram::for_tun(self.mtu));
        let mut buf = ReadBuf::new(frame.payload_mut());
        ready!(Pin::new(&mut *self.dev).poll_read(cx, &mut buf))?;
        let len = buf.filled().len();
        if len == 0 {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        frame.set_payload_len(len);
        Poll::Ready(Ok(self.next.take().unwrap()))
    }
}

#[cfg(feature = "netstack")]
impl Device for crate::netstack::VirtualTun {
    fn writer(&mut self) -> &mut (impl AsyncWrite + Unpin) {
        self
    }

    fn poll_packet(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Datagram>> {
        self.poll_frame(cx).map(Ok)
    }
}

pub(super) async fn read_first(dev: &mut impl Device) -> Result<PendingPacket> {
    let frame = poll_fn(|cx| dev.poll_packet(cx))
        .await
        .map_err(DeviceError)?;
    Ok(PendingPacket {
        frame,
        since: Instant::now(),
    })
}

// Poll once, never wait for a second IP packet to fill a QUIC packet.
pub(super) async fn read_ready(dev: &mut impl Device) -> Result<Option<Datagram>> {
    poll_fn(|cx| {
        Poll::Ready(match dev.poll_packet(cx) {
            Poll::Pending => Ok(None),
            Poll::Ready(r) => Ok(Some(r.map_err(DeviceError)?)),
        })
    })
    .await
}

#[cfg(all(test, feature = "netstack"))]
#[tokio::test]
async fn cold_virtual_tun_and_bursts_keep_ipv4_and_ipv6_boundaries() -> Result<()> {
    use super::{maintain_userspace, TunnelOptions};
    use crate::{netstack::Stack, test_peer::Peer};
    use hickory_resolver::net::runtime::DnsUdpSocket;
    use std::time::Duration;
    let peer = Peer::start(true, true).await?;
    let (stack, mut dev) = Stack::new(
        Some([192, 0, 2, 10].into()),
        Some("2001:db8::10".parse()?),
        1280,
    )?;
    let socket = stack.udp(11223)?;
    let opts = TunnelOptions::default();
    let exchange = async {
        for target in ["192.0.2.11:30455", "[2001:db8::11]:30455"] {
            let target = target.parse()?;
            for burst in [1u8, 16] {
                for id in 0..burst {
                    let len = if id % 2 == 0 { 1160 } else { 32 };
                    socket.send_to(&vec![id; len], target).await?;
                }
                let mut seen = [false; 16];
                for _ in 0..burst {
                    let mut data = [0; 1280];
                    let (n, addr) = socket.recv_from(&mut data).await?;
                    assert_eq!(addr, target);
                    let id = data[0];
                    assert!(id < burst && !seen[id as usize]);
                    seen[id as usize] = true;
                    assert_eq!(n, if id % 2 == 0 { 1160 } else { 32 });
                    assert!(data[..n].iter().all(|&b| b == id));
                }
            }
        }
        anyhow::Ok(())
    };
    tokio::select! {
        r = maintain_userspace(&mut dev, &peer.tls, &peer.options, &opts, std::future::pending()) => {
            anyhow::bail!("unexpected driver exit: {r:?}")
        }
        r = tokio::time::timeout(Duration::from_secs(3), exchange) => r??,
    }
    assert_eq!(peer.requests.len(), 1);
    Ok(())
}
