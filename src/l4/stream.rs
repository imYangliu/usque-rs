//! Bounded queues bridge Tokio's byte-stream API and quiche's single owner.
//! An empty chunk means FIN. A lost channel without FIN means a reset.
use super::{Ready, Session};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use quiche::h3;
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc, oneshot},
};
use tokio_util::sync::PollSender;

const CHUNK: usize = 16 * 1024;
const DEPTH: usize = 4;

pub struct Stream {
    wake: Arc<Ready>,
    id: u64,
    reads: mpsc::Receiver<Bytes>,
    writes: PollSender<Bytes>,
    pending: Bytes,
    eof: bool,
    fin: Option<oneshot::Receiver<()>>,
}

pub(super) struct Pump {
    reads: mpsc::Sender<Bytes>,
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
    let stream = Stream {
        wake,
        id,
        reads: down,
        writes: PollSender::new(up),
        pending: Bytes::new(),
        eof: false,
        fin: Some(fin),
    };
    let pump = Pump {
        reads,
        writes,
        pending: None,
        readable: false,
        finished: false,
        eof: false,
        fin: Some(sent),
    };
    (stream, pump)
}

fn reset() -> io::Error {
    io::Error::from(io::ErrorKind::ConnectionReset)
}

impl AsyncRead for Stream {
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
            self.wake.mark(self.id);
            self.eof = self.pending.is_empty();
        }
        let n = buf.remaining().min(self.pending.len());
        buf.put_slice(&self.pending[..n]);
        self.pending.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl Stream {
    fn enqueue(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<()>> {
        ready!(self.writes.poll_reserve(cx)).map_err(|_| reset())?;
        self.writes
            .send_item(Bytes::copy_from_slice(buf))
            .map_err(|_| reset())?;
        self.wake.mark(self.id);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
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

impl Drop for Stream {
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
            let Ok(place) = self.reads.try_reserve() else {
                break;
            };
            if !self.readable {
                place.send(Bytes::new());
                self.eof = true;
                break;
            }
            let mut buf = BytesMut::with_capacity(CHUNK).limit(CHUNK);
            match session.h3.recv_body_buf(conn, id, &mut buf) {
                Ok(0) | Err(h3::Error::Done) => self.readable = false,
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
