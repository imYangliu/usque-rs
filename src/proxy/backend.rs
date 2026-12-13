//! Both proxy front ends use this closed set of MASQUE transports. There
//! is intentionally no host TCP connector for a target.
use super::events;
use crate::l4;
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Clone)]
pub enum Backend {
    Direct(l4::Client),
    #[cfg(feature = "netstack")]
    Tunnel(crate::netstack::Stack),
}

impl From<l4::Client> for Backend {
    fn from(client: l4::Client) -> Self {
        Self::Direct(client)
    }
}

#[cfg(feature = "netstack")]
impl From<crate::netstack::Stack> for Backend {
    fn from(stack: crate::netstack::Stack) -> Self {
        Self::Tunnel(stack)
    }
}

impl Backend {
    pub(super) async fn connect(&self, addr: SocketAddr) -> io::Result<Stream> {
        match self {
            Self::Direct(client) => client.connect(addr).await.map(|io| Stream::Direct {
                io,
                target: addr,
                guard: None,
            }),
            #[cfg(feature = "netstack")]
            Self::Tunnel(stack) => stack.connect(addr).await.map(Stream::Tunnel),
        }
    }
    pub(super) fn supports(&self, addr: SocketAddr) -> bool {
        match self {
            Self::Direct(_) => crate::config::unicast(addr.ip()),
            #[cfg(feature = "netstack")]
            Self::Tunnel(stack) => stack.supports(addr),
        }
    }
    pub(super) fn supports_udp(&self) -> bool {
        match self {
            Self::Direct(_) => false,
            #[cfg(feature = "netstack")]
            Self::Tunnel(_) => true,
        }
    }
}

pub(super) enum Stream {
    Direct {
        io: l4::Stream,
        target: SocketAddr,
        guard: Option<events::Disconnect>,
    },
    #[cfg(feature = "netstack")]
    Tunnel(crate::netstack::Tcp),
}

trait Io: AsyncRead + AsyncWrite + Unpin {}
impl<T: AsyncRead + AsyncWrite + Unpin> Io for T {}

impl Stream {
    pub(super) fn observe(&mut self, queue: &events::Queue) {
        match self {
            Self::Direct { target, guard, .. } => *guard = events::connect(queue, *target),
            #[cfg(feature = "netstack")]
            Self::Tunnel(_) => {}
        }
    }

    fn inner(self: Pin<&mut Self>) -> Pin<&mut dyn Io> {
        match self.get_mut() {
            Self::Direct { io, .. } => Pin::new(io),
            #[cfg(feature = "netstack")]
            Self::Tunnel(stream) => Pin::new(stream),
        }
    }
}
impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.inner().poll_read(cx, buf)
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.inner().poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner().poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner().poll_shutdown(cx)
    }
}
