//! Only serialize session selection and HEADERS submission. A slow CONNECT
//! response must not hold the lock or block activity on another stream.
use super::MAX_DRAINING;
use crate::{
    tls::TlsMaterial,
    transport::{
        http2::{Channel, Driver, Session},
        Options,
    },
};
use bytes::{Buf, Bytes};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Weak},
    task::{ready, Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Mutex,
};

pub(super) struct Client {
    tls: TlsMaterial,
    opts: Options,
    pool: Mutex<Pool>,
}

#[derive(Default)]
struct Pool {
    active: Option<Session>,
    draining: Vec<Weak<Driver>>,
}

impl Client {
    pub fn new(tls: TlsMaterial, opts: Options) -> Self {
        Self {
            tls,
            opts,
            pool: Mutex::default(),
        }
    }

    pub async fn connect(&self, addr: SocketAddr) -> io::Result<Stream> {
        let mut pool = self.pool.lock().await;
        let mut fresh = false;
        let pending = loop {
            if pool.active.is_none() {
                pool.draining
                    .retain(|d| d.upgrade().is_some_and(|driver| !driver.closed()));
                if pool.draining.len() > MAX_DRAINING {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "all HTTP/2 sessions are draining",
                    ));
                }
                pool.active = Some(
                    Session::connect(&self.tls, &self.opts)
                        .await
                        .map_err(io::Error::other)?,
                );
                fresh = true;
            }
            let request = http::Request::connect(addr.to_string())
                .version(http::Version::HTTP_2)
                .body(())
                .map_err(io::Error::other)?;
            match pool.active.as_mut().unwrap().submit(request).await {
                Ok(pending) => break pending,
                Err(e) => {
                    // poll_ready observes GOAWAY. Only an unsubmitted request
                    // can move to a new connection, never a response or body.
                    let old = pool.active.take().unwrap();
                    pool.draining.push(Arc::downgrade(&old.driver));
                    if fresh {
                        return Err(io::Error::other(e));
                    }
                }
            }
        };
        drop(pool);
        Ok(Stream {
            channel: pending.accept().await?,
            buffered: Bytes::new(),
            finished: false,
        })
    }
}

pub(super) struct Stream {
    channel: Channel,
    buffered: Bytes,
    finished: bool,
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.buffered.is_empty() {
            let Some(chunk) = ready!(self.channel.poll_chunk(cx))? else {
                return Poll::Ready(Ok(()));
            };
            self.buffered = chunk;
        }
        let n = self.buffered.len().min(buf.remaining());
        buf.put_slice(&self.buffered[..n]);
        self.buffered.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.finished {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = ready!(self.channel.poll_capacity(cx, buf.len().min(16384)))?;
        self.channel
            .write(Bytes::copy_from_slice(&buf[..n]), false)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // poll_write submits directly into h2 after reserving capacity.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.finished {
            // Only acknowledge FIN after h2 accepts it behind all prior DATA.
            self.channel.write(Bytes::new(), true)?;
            self.finished = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if !self.finished {
            self.channel.send.send_reset(h2::Reason::CANCEL);
        }
    }
}
