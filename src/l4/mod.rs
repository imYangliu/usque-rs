//! One lazy HTTP/3 or HTTP/2 connection per client. Each TCP target has its own
//! flow-controlled CONNECT stream. Only its driver touches QUIC state.
mod http2;
mod ready;
mod stream;
use ready::Ready;
#[cfg(test)]
mod tests;

use crate::{
    tls::TlsMaterial,
    transport::{status, Options, Session, Transport},
};
use quiche::h3;
use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};
pub use stream::Stream;
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::timeout,
};

const MAX_DRAINING: usize = 4;
const MAX_PENDING_RESETS: usize = 256;

#[derive(Clone)]
pub struct Client {
    backend: Backend,
    timeout: Duration,
}

#[derive(Clone)]
enum Backend {
    Http3(mpsc::Sender<Request>),
    Http2(Arc<http2::Client>),
}

type Reply = oneshot::Sender<io::Result<Stream>>;

struct Request {
    addr: SocketAddr,
    reply: Reply,
}

enum Active {
    Waiting(Reply),
    Open(stream::Pump),
}

fn disconnected() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, "HTTP/3 connection lost")
}

impl Client {
    /// Create a client on the current Tokio runtime. The first dial opens the session.
    pub fn new(tls: TlsMaterial, opts: Options) -> anyhow::Result<Self> {
        opts.validate()?;
        let timeout = opts.connect_timeout;
        let backend = match opts.transport {
            Transport::Http3 => {
                let (requests, rx) = mpsc::channel(128);
                tokio::spawn(driver(tls, opts, rx));
                Backend::Http3(requests)
            }
            Transport::Http2 => Backend::Http2(Arc::new(http2::Client::new(tls, opts))),
        };
        Ok(Self { backend, timeout })
    }

    /// Only return a stream after the peer has accepted the CONNECT request.
    pub async fn connect(&self, addr: SocketAddr) -> io::Result<Stream> {
        if addr.port() == 0 || !crate::config::unicast(addr.ip()) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        timeout(self.timeout, async {
            let requests = match &self.backend {
                Backend::Http2(client) => return client.connect(addr).await.map(Stream::http2),
                Backend::Http3(requests) => requests,
            };
            let (reply, result) = oneshot::channel();
            requests
                .send(Request { addr, reply })
                .await
                .map_err(|_| disconnected())?;
            result.await.map_err(|_| disconnected())?
        })
        .await?
    }
}

async fn driver(tls: TlsMaterial, opts: Options, mut requests: mpsc::Receiver<Request>) {
    let mut draining = JoinSet::new();
    let mut next: Option<Request> = None;
    loop {
        let first = match next.take() {
            Some(pending) => pending,
            None => tokio::select! {
                request=requests.recv() => match request { Some(r) => r, None => break },
                _=draining.join_next(), if !draining.is_empty() => continue,
            },
        };
        if first.reply.is_closed() {
            continue;
        }
        // Keep one slot for a live session in addition to MAX_DRAINING.
        // If that last session also retired with live streams, never park
        // the request queue waiting for a long-running stream to finish.
        while draining.try_join_next().is_some() {}
        if draining.len() > MAX_DRAINING {
            log::debug!("L4 dial refused while all HTTP/3 sessions are draining");
            let _ = first.reply.send(Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "all HTTP/3 sessions are draining",
            )));
            continue;
        }
        let session = match Session::connect(&tls, &opts, false).await {
            Ok(s) => s,
            Err(e) => {
                log::warn!("L4 handshake failed: {e:#}");
                let _ = first.reply.send(Err(disconnected()));
                // Only fail the requests already waiting on this handshake.
                for _ in 0..requests.len() {
                    if let Ok(r) = requests.try_recv() {
                        let _ = r.reply.send(Err(disconnected()));
                    }
                }
                continue;
            }
        };
        let mut worker = Worker::new(session);
        next = Some(first);
        // Only a request not submitted to quiche may move to another
        // connection. Never replay accepted streams or their payload.
        match worker.accept(&mut requests, &mut next).await {
            Ok(()) if !worker.streams.is_empty() => {
                draining.spawn(worker.drain());
            }
            result => {
                if let Err(e) = result {
                    log::warn!("L4 session ended: {e:#}");
                }
                worker.session.wire.close().await;
            }
        }
    }
    while draining.join_next().await.is_some() {}
}

struct Worker {
    session: Session,
    streams: HashMap<u64, Active>,
    resets: Vec<u64>,
    wake: Arc<Ready>,
    runnable: Vec<u64>,
    retiring: bool,
}

impl Worker {
    fn new(session: Session) -> Self {
        Self {
            session,
            streams: HashMap::new(),
            resets: Vec::new(),
            wake: Arc::default(),
            runnable: Vec::new(),
            retiring: false,
        }
    }

    async fn accept(
        &mut self,
        requests: &mut mpsc::Receiver<Request>,
        next: &mut Option<Request>,
    ) -> anyhow::Result<()> {
        loop {
            self.pump()?;
            if self.retiring {
                return Ok(());
            }
            if let Some(r) = next.take().filter(|r| !r.reply.is_closed()) {
                *next = self.submit(r);
            }
            self.session.wire.flush()?;
            tokio::select! {
                result=self.wait()=>result?,
                incoming=requests.recv(),if next.is_none()=>{
                    let Some(r)=incoming else {return Ok(())};
                    *next=Some(r);
                }
            }
        }
    }

    async fn drain(mut self) {
        let result = async {
            while !self.streams.is_empty() {
                self.session.wire.flush()?;
                self.wait().await?;
                self.pump()?;
            }
            self.session.wire.flush()
        }
        .await;
        if let Err(e) = result {
            log::debug!("retired L4 session ended: {e:#}");
        }
        self.session.wire.close().await;
    }

    async fn wait(&mut self) -> anyhow::Result<()> {
        tokio::select! {
            result=self.session.wire.wait()=>result,
            ()=self.wake.notified()=>Ok(()),
        }
    }

    fn submit(&mut self, r: Request) -> Option<Request> {
        let headers = [
            h3::Header::new(b":method", b"CONNECT"),
            h3::Header::new(b":authority", r.addr.to_string().as_bytes()),
        ];
        match self
            .session
            .h3
            .send_request(&mut self.session.wire.conn, &headers, false)
        {
            Ok(id) => {
                let mut reply = r.reply;
                self.wake.watch(id, &mut reply);
                self.streams.insert(id, Active::Waiting(reply));
            }
            Err(
                h3::Error::StreamBlocked | h3::Error::TransportError(quiche::Error::StreamLimit),
            ) => return Some(r),
            Err(e) => {
                let _ = r.reply.send(Err(io::Error::other(e)));
            }
        }
        None
    }

    fn pump(&mut self) -> anyhow::Result<()> {
        loop {
            match self.session.h3.poll(&mut self.session.wire.conn) {
                Ok((cutoff, h3::Event::GoAway)) => {
                    self.retiring = true;
                    self.streams.retain(|&id, _| {
                        if id < cutoff {
                            return true;
                        }
                        reset(&mut self.session, id, &mut self.resets);
                        false
                    });
                }
                Ok((id, event)) => {
                    let Some(active) = self.streams.get_mut(&id) else {
                        continue;
                    };
                    match (active, event) {
                        (Active::Waiting(_), h3::Event::Headers { list, .. }) => {
                            let code = status(&list).ok();
                            if code.is_some_and(|s| (100..200).contains(&s)) {
                                continue;
                            }
                            if let Some(Active::Waiting(reply)) = self.streams.remove(&id) {
                                if let Some(pump) = accept_stream(reply, code, &self.wake, id) {
                                    self.streams.insert(id, Active::Open(pump));
                                    continue;
                                }
                            }
                        }
                        (Active::Open(pump), h3::Event::Data) => {
                            pump.readable = true;
                            self.runnable.push(id);
                            continue;
                        }
                        (Active::Open(pump), h3::Event::Finished) => {
                            pump.finished = true;
                            self.runnable.push(id);
                            continue;
                        }
                        (_, h3::Event::Reset(_) | h3::Event::Data | h3::Event::Finished) => {
                            self.streams.remove(&id);
                        }
                        _ => continue,
                    }
                    reset(&mut self.session, id, &mut self.resets);
                }
                Err(h3::Error::Done) => break,
                Err(e) => return Err(e.into()),
            }
        }
        // quiche reports writable edges, including the peer's flow-control
        // updates after a partial body write. Consume all edges before writing
        // to avoid processing a newly re-armed stream twice in this turn.
        while let Some(id) = self.session.wire.conn.stream_writable_next() {
            self.runnable.push(id);
        }
        self.wake.collect(&mut self.runnable);
        for id in self.runnable.drain(..) {
            let Some(active) = self.streams.get_mut(&id) else {
                continue;
            };
            match active {
                Active::Waiting(reply) if !reply.is_closed() => continue,
                Active::Open(pump) if !pump.cancelled() => {
                    if pump.drive(&mut self.session, id, &self.wake).is_ok() {
                        if pump.completed() {
                            self.streams.remove(&id);
                        }
                        continue;
                    }
                }
                _ => {}
            }
            if matches!(active,Active::Open(pump) if pump.sent_fin()) {
                // A completed write half can still have bytes in flight.
                // Cancel only reads when the application drops the handle.
                let _ = self.session.wire.conn.stream_shutdown(
                    id,
                    quiche::Shutdown::Read,
                    h3::WireErrorCode::RequestCancelled as u64,
                );
                self.resets.push(id);
            } else {
                reset(&mut self.session, id, &mut self.resets);
            }
            self.streams.remove(&id);
        }
        self.resets.retain(|&id| {
            let conn = &mut self.session.wire.conn;
            if !conn.stream_finished(id) || conn.stream_capacity(id).is_ok() {
                return true;
            }
            // quiche 0.30 keeps HTTP/3 state after a QUIC reset until an H3
            // operation observes the closed transport stream. No bytes can
            // be written here (see quiche's collect_reset_streams test).
            let _ = self.session.h3.send_body(conn, id, &[], true);
            false
        });
        self.retiring |= self.resets.len() >= MAX_PENDING_RESETS;
        Ok(())
    }
}

fn reset(session: &mut Session, id: u64, resets: &mut Vec<u64>) {
    for direction in [quiche::Shutdown::Read, quiche::Shutdown::Write] {
        let _ = session.wire.conn.stream_shutdown(
            id,
            direction,
            h3::WireErrorCode::RequestCancelled as u64,
        );
    }
    resets.push(id);
}

fn accept_stream(
    reply: Reply,
    code: Option<u16>,
    wake: &Arc<Ready>,
    id: u64,
) -> Option<stream::Pump> {
    let code = code?;
    if !(200..300).contains(&code) {
        let _ = reply.send(Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("CONNECT rejected with HTTP {code}"),
        )));
        return None;
    }
    let (stream, pump) = stream::pair(wake.clone(), id);
    reply.send(Ok(stream)).ok()?;
    Some(pump)
}
