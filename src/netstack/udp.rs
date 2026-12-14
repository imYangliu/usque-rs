use super::{SocketAddr, Stack};
use hickory_resolver::net::runtime::{DnsUdpSocket, TokioTime};
use smoltcp::iface::SocketHandle;
use smoltcp::socket::udp::{PacketBuffer, PacketMetadata, RecvError, SendError, Socket};
use std::{
    io,
    task::{Context, Poll},
};

/// Maximum number of packets retained for one SOCKS association's DNS
/// requests. The receive ring can accommodate an equally large reply burst.
pub(crate) const UDP_BURST: usize = 64;

pub struct Udp {
    stack: Stack,
    handle: SocketHandle,
    port: u16,
}

pub(crate) fn fits(mtu: usize, target: SocketAddr, len: usize) -> bool {
    let overhead = if target.is_ipv4() { 28 } else { 48 };
    len <= mtu - overhead
}

impl Stack {
    pub fn udp(&self, port: u16) -> io::Result<Udp> {
        self.bind_udp(port, 16)
    }

    pub(crate) fn udp_relay(&self) -> io::Result<Udp> {
        self.bind_udp(0, UDP_BURST)
    }

    fn bind_udp(&self, port: u16, rx_packets: usize) -> io::Result<Udp> {
        let mut state = self.state();
        let port = state.udp_ports.reserve(port)?;
        let buffer = |packets| {
            PacketBuffer::new(
                vec![PacketMetadata::EMPTY; packets],
                vec![0; (state.mtu * packets).max(16 * 1024)],
            )
        };
        let mut socket = Socket::new(buffer(rx_packets), buffer(16));
        if socket.bind(port).is_err() {
            state.udp_ports.release(port);
            return Err(io::ErrorKind::AddrInUse.into());
        }
        let handle = state.sockets.add(socket);
        Ok(Udp {
            stack: self.clone(),
            handle,
            port,
        })
    }
}

impl DnsUdpSocket for Udp {
    type Time = TokioTime;

    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        target: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        let mut state = self.stack.state();
        state.check(target)?;
        if !fits(state.mtu, target, buf.len()) {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        }
        let socket = state.sockets.get_mut::<Socket>(self.handle);
        match socket.send_slice(buf, target) {
            Ok(()) => {
                state.wake();
                Poll::Ready(Ok(buf.len()))
            }
            Err(SendError::BufferFull) => {
                socket.register_send_waker(cx.waker());
                Poll::Pending
            }
            Err(SendError::Unaddressable) => Poll::Ready(Err(io::ErrorKind::InvalidInput.into())),
        }
    }
    fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        let mut state = self.stack.state();
        let socket = state.sockets.get_mut::<Socket>(self.handle);
        match socket.recv_slice(buf) {
            Ok((n, meta)) => Poll::Ready(Ok((
                n,
                SocketAddr::new(meta.endpoint.addr.into(), meta.endpoint.port),
            ))),
            Err(RecvError::Exhausted) => {
                socket.register_recv_waker(cx.waker());
                Poll::Pending
            }
            Err(RecvError::Truncated) => Poll::Ready(Err(io::ErrorKind::InvalidData.into())),
        }
    }
}
impl Drop for Udp {
    fn drop(&mut self) {
        let mut state = self.stack.state();
        // A short-lived DNS socket may be dropped immediately after send_to.
        // Dispatch its queued packets before releasing the socket.
        while state.sockets.get::<Socket>(self.handle).send_queue() > 0 {
            let queued = state.outbound.len();
            state.egress();
            if state.outbound.len() == queued {
                break;
            }
        }
        state.sockets.remove(self.handle);
        state.udp_ports.release(self.port);
        state.wake();
    }
}
