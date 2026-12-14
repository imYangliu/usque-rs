use super::{SocketAddr, Stack, State};
use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp::{CongestionControl, Socket, SocketBuffer, State as Phase};
use std::{
    future::poll_fn,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct Tcp {
    stack: Stack,
    handle: SocketHandle,
    port: u16,
    eof: bool,
}

pub(super) struct Closing {
    handle: SocketHandle,
    port: u16,
    until: Instant,
}

impl State {
    /// Retain the send buffer for the last FIN, but bound the time and
    /// memory held by abandoned peers even during rapid connection churn.
    pub(super) fn reap(&mut self) {
        if self.closing.is_empty() {
            return;
        }
        let now = Instant::now();
        self.closing.retain(|c| {
            let socket = self.sockets.get::<Socket>(c.handle);
            if c.until > now && !matches!(socket.state(), Phase::Closed | Phase::TimeWait) {
                return true;
            }
            self.sockets.remove(c.handle);
            self.tcp_ports.release(c.port);
            false
        });
    }
}

impl Stack {
    fn open_tcp(
        &self,
        port: u16,
        init: impl FnOnce(&mut Socket<'static>, &mut smoltcp::iface::Interface, u16) -> io::Result<()>,
    ) -> io::Result<Tcp> {
        let mut state = self.state();
        state.reap();
        let port = state.tcp_ports.reserve(port)?;
        let (rx, tx) = match state.tcp_buffers {
            super::TcpBuffers::Standard => (128, 64),
            super::TcpBuffers::Compact => (32, 16),
        };
        let mut socket = Socket::new(
            SocketBuffer::new(vec![0; rx * 1024]),
            SocketBuffer::new(vec![0; tx * 1024]),
        );
        socket.set_congestion_control(CongestionControl::Cubic);
        socket.set_nagle_enabled(false);
        if let Err(e) = init(&mut socket, &mut state.iface, port) {
            state.tcp_ports.release(port);
            return Err(e);
        }
        let handle = state.sockets.add(socket);
        state.wake();
        Ok(Tcp {
            stack: self.clone(),
            port,
            handle,
            eof: false,
        })
    }

    pub async fn connect(&self, addr: SocketAddr) -> io::Result<Tcp> {
        self.state().check(addr)?;
        let stream = self.open_tcp(0, |socket, iface, port| {
            socket
                .connect(iface.context(), addr, port)
                .map_err(|_| io::Error::from(io::ErrorKind::AddrNotAvailable))
        })?;
        stream.established().await?;
        Ok(stream)
    }

    #[cfg(test)]
    pub(super) fn listen(&self, port: u16) -> io::Result<Tcp> {
        self.open_tcp(port, |socket, _, port| {
            socket
                .listen(port)
                .map_err(|_| io::Error::from(io::ErrorKind::AddrInUse))
        })
    }
}

impl Tcp {
    pub(super) async fn established(&self) -> io::Result<()> {
        poll_fn(|cx| {
            let mut state = self.stack.state();
            let socket = state.sockets.get_mut::<Socket>(self.handle);
            match socket.state() {
                Phase::Listen | Phase::SynSent | Phase::SynReceived => {
                    socket.register_send_waker(cx.waker());
                    Poll::Pending
                }
                Phase::Established | Phase::CloseWait => Poll::Ready(Ok(())),
                _ => Poll::Ready(Err(io::ErrorKind::ConnectionRefused.into())),
            }
        })
        .await
    }
}

impl AsyncRead for Tcp {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 || this.eof {
            return Poll::Ready(Ok(()));
        }
        let mut s = this.stack.state();
        let socket = s.sockets.get_mut::<Socket>(this.handle);
        if socket.can_recv() {
            let n = socket
                .recv_slice(buf.initialize_unfilled())
                .map_err(|_| io::ErrorKind::ConnectionReset)?;
            buf.advance(n);
            s.wake();
            return Poll::Ready(Ok(()));
        }
        if !socket.may_recv() {
            if socket.state() == Phase::Closed {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            this.eof = true;
            return Poll::Ready(Ok(()));
        }
        socket.register_recv_waker(cx.waker());
        Poll::Pending
    }
}
impl AsyncWrite for Tcp {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut s = self.stack.state();
        let socket = s.sockets.get_mut::<Socket>(self.handle);
        if !socket.may_send() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if !socket.can_send() {
            socket.register_send_waker(cx.waker());
            return Poll::Pending;
        }
        let n = socket
            .send_slice(buf)
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        s.wake();
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut s = self.stack.state();
        s.sockets.get_mut::<Socket>(self.handle).close();
        s.wake();
        Poll::Ready(Ok(()))
    }
}
impl Drop for Tcp {
    fn drop(&mut self) {
        let mut s = self.stack.state();
        let socket = s.sockets.get_mut::<Socket>(self.handle);
        socket.close();
        if matches!(socket.state(), Phase::Closed | Phase::TimeWait) {
            s.sockets.remove(self.handle);
            s.tcp_ports.release(self.port);
        } else {
            if s.closing.len() >= 64 {
                let first = s.closing.pop_front().unwrap();
                s.sockets.remove(first.handle);
                s.tcp_ports.release(first.port);
            }
            s.closing.push_back(Closing {
                handle: self.handle,
                port: self.port,
                until: Instant::now() + Duration::from_secs(10),
            });
        }
        s.wake();
    }
}
