//! Bounded queues bridge Tokio's byte-stream API and quiche's single owner.
//! An empty chunk means FIN. A lost channel without FIN means a reset.
use super::{Ready, Session};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use quiche::h3;
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        atomic::{fence, AtomicBool, Ordering},
        Arc,
    },
    task::{ready, Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc, oneshot},
};
use tokio_util::sync::PollSender;

const CHUNK: usize = 16 * 1024;
const DEPTH: usize = 4;

pub struct Stream(Backend);

enum Backend {
    Http3(Http3),
    Http2(super::http2::Stream),
}

impl Stream {
    pub(super) fn http2(stream: super::http2::Stream) -> Self {
        Self(Backend::Http2(stream))
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.0 {
            Backend::Http3(stream) => Pin::new(stream).poll_read(cx, buf),
            Backend::Http2(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.0 {
            Backend::Http3(stream) => Pin::new(stream).poll_write(cx, buf),
            Backend::Http2(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            Backend::Http3(stream) => Pin::new(stream).poll_flush(cx),
            Backend::Http2(stream) => Pin::new(stream).poll_flush(cx),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            Backend::Http3(stream) => Pin::new(stream).poll_shutdown(cx),
            Backend::Http2(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

struct Http3 {
    wake: Arc<Ready>,
    id: u64,
    reads: mpsc::Receiver<Bytes>,
    stalled: Arc<AtomicBool>,
    writes: PollSender<Bytes>,
    pending: Bytes,
    eof: bool,
    fin: Option<oneshot::Receiver<()>>,
}

pub(super) struct Pump {
    reads: mpsc::Sender<Bytes>,
    stalled: Arc<AtomicBool>,
    writes: mpsc::Receiver<Bytes>,
    pending: Option<Bytes>,
    pub readable: bool,
    pub finished: bool,
    eof: bool,
    fin: Option<oneshot::Sender<()>>,
}

pub(super) fn pair(wake: Arc<Ready>, id: u64) -> (Stream, Pump) {
    let (up, writes) = mpsc::channel(DEPTH);
    let (reads, down) = mpsc::channel(DEPTH);
    let (sent, fin) = oneshot::channel();
    let stalled = Arc::new(AtomicBool::new(false));
    let stream = Http3 {
        stalled: stalled.clone(),
        wake,
        id,
        reads: down,
        writes: PollSender::new(up),
        pending: Bytes::new(),
        eof: false,
        fin: Some(fin),
    };
    let pump = Pump {
        stalled,
        reads,
        writes,
        pending: None,
        readable: false,
        finished: false,
        eof: false,
        fin: Some(sent),
    };
    (Stream(Backend::Http3(stream)), pump)
}

fn reset() -> io::Error {
    io::Error::from(io::ErrorKind::ConnectionReset)
}

impl AsyncRead for Http3 {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.pending.is_empty() {
            self.pending = ready!(self.reads.poll_recv(cx)).ok_or_else(reset)?;
            // Pair with drive: publish the freed permit before checking stalled.
            fence(Ordering::SeqCst);
            if self.stalled.swap(false, Ordering::AcqRel) {
                self.wake.mark(self.id);
            }
            self.eof = self.pending.is_empty();
        }
        let n = buf.remaining().min(self.pending.len());
        buf.put_slice(&self.pending[..n]);
        self.pending.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl Http3 {
    fn enqueue(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<()>> {
        ready!(self.writes.poll_reserve(cx)).map_err(|_| reset())?;
        self.writes
            .send_item(Bytes::copy_from_slice(buf))
            .map_err(|_| reset())?;
        self.wake.mark(self.id);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Http3 {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = buf.len().min(CHUNK);
        if n != 0 {
            ready!(self.enqueue(cx, &buf[..n]))?;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Data is submitted to the driver immediately in poll_write.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.writes.is_closed() {
            ready!(self.enqueue(cx, &[]))?;
            self.writes.close();
        }
        // Wait until quiche accepts every queued byte and the FIN. If the
        // session is reset meanwhile, dropping the sender reports a failure.
        if let Some(fin) = &mut self.fin {
            let result = ready!(Pin::new(fin).poll(cx));
            self.fin = None;
            result.map_err(|_| reset())?;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for Http3 {
    fn drop(&mut self) {
        self.reads.close();
        self.wake.mark(self.id);
    }
}

impl Pump {
    pub fn cancelled(&self) -> bool {
        self.reads.is_closed() && !self.eof
    }

    pub fn sent_fin(&self) -> bool {
        self.fin.is_none()
    }
    pub fn completed(&self) -> bool {
        self.eof && self.fin.is_none()
    }

    pub fn drive(&mut self, session: &mut Session, id: u64, wake: &Ready) -> h3::Result<()> {
        let conn = &mut session.wire.conn;
        while self.readable || (self.finished && !self.eof) {
            let place = match self.reads.try_reserve() {
                Ok(place) => place,
                Err(mpsc::error::TrySendError::Closed(())) => break,
                Err(mpsc::error::TrySendError::Full(())) => {
                    // The paired fences prevent both threads from missing
                    // each other's store (stalled flag vs. channel capacity).
                    self.stalled.store(true, Ordering::Release);
                    fence(Ordering::SeqCst);
                    let Ok(place) = self.reads.try_reserve() else {
                        break;
                    };
                    self.stalled.store(false, Ordering::Release);
                    place
                }
            };
            if !self.readable {
                place.send(Bytes::new());
                self.eof = true;
                break;
            }
            let mut buf = BytesMut::with_capacity(CHUNK).limit(CHUNK);
            match session.h3.recv_body_buf(conn, id, &mut buf) {
                Ok(0) | Err(h3::Error::Done) => {
                    self.readable = false;
                    // Draining the body can queue Finished without further I/O.
                    if !self.finished && conn.stream_finished(id) {
                        wake.mark(id);
                    }
                }
                Ok(_) => {
                    place.send(buf.into_inner().freeze());
                }
                Err(e) => return Err(e),
            }
        }
        // Limit work per stream. Partial writes retain the unsent Bytes slice.
        for _ in 0..DEPTH {
            if self.fin.is_none() {
                break;
            }
            if self.pending.is_none() {
                match self.writes.try_recv() {
                    Ok(data) => self.pending = Some(data),
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        return Err(h3::Error::RequestCancelled)
                    }
                }
            }
            let data = self.pending.as_mut().unwrap();
            let len = data.len();
            let result = if len == 0 {
                session.h3.send_body(conn, id, &[], true)
            } else {
                session.h3.send_body_zc(conn, id, data, false)
            };
            match result {
                Ok(n) if n == len => {
                    self.pending = None;
                    if len == 0 {
                        if let Some(sent) = self.fin.take() {
                            let _ = sent.send(());
                        }
                    }
                }
                Ok(_) | Err(h3::Error::Done | h3::Error::StreamBlocked) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
        if !self.writes.is_empty() && self.fin.is_some() {
            wake.mark(id);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn partial_reads_only_wake_a_stalled_driver() {
        let ready = Arc::new(Ready::default());
        let (mut stream, pump) = pair(ready.clone(), 12);
        pump.reads.try_send((&b"abcdef"[..]).into()).unwrap();
        let mut part = [0; 3];
        let mut ids = Vec::new();
        stream.read_exact(&mut part).await.unwrap();
        assert_eq!(&part, b"abc");
        ready.collect(&mut ids);
        assert!(ids.is_empty());
        stream.read_exact(&mut part).await.unwrap();
        assert_eq!(&part, b"def");
        ready.collect(&mut ids);
        assert!(ids.is_empty());

        pump.stalled.store(true, Ordering::Release);
        for (data, expected) in [(b"ghi", &[12][..]), (b"jkl", &[][..])] {
            pump.reads.try_send(data.as_slice().into()).unwrap();
            stream.read_exact(&mut part).await.unwrap();
            assert_eq!(&part, data);
            ready.collect(&mut ids);
            assert_eq!(ids, expected);
            ids.clear();
        }
        drop(stream);
        ready.collect(&mut ids);
        assert_eq!(ids, [12]);
    }
}
