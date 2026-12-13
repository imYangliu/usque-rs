//! Use the same IP device for the resolver's UDP traffic and TCP fallback.
//! Tokio still runs Hickory's background tasks and timers.
use super::{Stack, Tcp, Udp};
use hickory_resolver::net::runtime::{
    DnsTcpStream, RuntimeProvider, TokioHandle, TokioRuntimeProvider, TokioTime,
};
use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Clone)]
pub struct TunnelRuntime {
    stack: Stack,
    runtime: TokioRuntimeProvider,
}

impl TunnelRuntime {
    pub fn new(stack: Stack) -> Self {
        Self {
            stack,
            runtime: TokioRuntimeProvider::default(),
        }
    }
}

impl RuntimeProvider for TunnelRuntime {
    type Handle = TokioHandle;
    type Timer = TokioTime;
    type Udp = Udp;
    type Tcp = Tcp;
    fn create_handle(&self) -> Self::Handle {
        self.runtime.create_handle()
    }

    fn bind_udp(
        &self,
        local: SocketAddr,
        _server: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<Udp>> + Send>> {
        Box::pin(std::future::ready(self.stack.udp(local.port())))
    }
    fn connect_tcp(
        &self,
        remote: SocketAddr,
        _bind: Option<SocketAddr>,
        wait: Option<Duration>,
    ) -> Pin<Box<dyn Future<Output = io::Result<Tcp>> + Send>> {
        let stack = self.stack.clone();
        Box::pin(async move {
            tokio::time::timeout(
                wait.unwrap_or(Duration::from_secs(5)),
                stack.connect(remote),
            )
            .await?
        })
    }
}

impl DnsTcpStream for Tcp {
    type Time = TokioTime;
}

impl futures_io::AsyncRead for Tcp {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut read = ReadBuf::new(out);
        AsyncRead::poll_read(self, cx, &mut read).map_ok(|()| read.filled().len())
    }
}
impl futures_io::AsyncWrite for Tcp {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(self, cx)
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(self, cx)
    }
}
