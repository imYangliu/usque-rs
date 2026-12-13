//! One lazy HTTP/3 connection per client. Each TCP target has its own
//! flow-controlled CONNECT stream. Only the driver touches the QUIC state.
mod stream;
#[cfg(test)]
mod tests;

use crate::{
    tls::TlsMaterial,
    transport::{status, Options, Session},
};
use quiche::h3;
use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};
pub use stream::Stream;
use tokio::{
    sync::{mpsc, oneshot, Notify},
    time::timeout,
};

#[derive(Clone)]
pub struct Client {
    requests: mpsc::Sender<Request>,
    wake: Arc<Notify>,
    timeout: Duration,
}

struct Request {
    addr: SocketAddr,
    reply: oneshot::Sender<io::Result<()>>,
    pump: stream::Pump,
}

struct Active {
    reply: Option<oneshot::Sender<io::Result<()>>>,
    pump: stream::Pump,
}

fn disconnected() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, "HTTP/3 connection lost")
}

impl Client {
    /// Create a client on the current Tokio runtime. The first dial starts QUIC.
    pub fn new(tls: TlsMaterial, opts: Options) -> anyhow::Result<Self> {
        opts.validate()?;
        let (requests, rx) = mpsc::channel(128);
        let wake = Arc::new(Notify::new());
        let timeout = opts.connect_timeout;
        tokio::spawn(driver(tls, opts, rx, wake.clone()));
        Ok(Self {
            requests,
            wake,
            timeout,
        })
    }

    /// Only return a stream after the peer has accepted the CONNECT request.
    pub async fn connect(&self, addr: SocketAddr) -> io::Result<Stream> {
        if addr.port() == 0 {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        timeout(self.timeout, async {
            let (stream, pump) = stream::pair(self.clone());
            let (reply, result) = oneshot::channel();
            self.requests
                .send(Request { addr, reply, pump })
                .await
                .map_err(|_| disconnected())?;
            result.await.map_err(|_| disconnected())??;
            Ok(stream)
        })
        .await?
    }
}

async fn driver(
    tls: TlsMaterial,
    opts: Options,
    mut requests: mpsc::Receiver<Request>,
    wake: Arc<Notify>,
) {
    while let Some(first) = requests.recv().await {
        if first.reply.is_closed() {
            continue;
        }
        let mut session = match Session::connect(&tls, &opts, false).await {
            Ok(s) => s,
            Err(e) => {
                log::warn!("L4 handshake failed: {e:#}");
                let _ = first.reply.send(Err(disconnected()));
                // Fail peers waiting for this same handshake, without serial retries.
                while let Ok(r) = requests.try_recv() {
                    let _ = r.reply.send(Err(disconnected()));
                }
                continue;
            }
        };
        if let Err(e) = serve(&mut session, &mut requests, &wake, first).await {
            log::warn!("L4 session ended: {e:#}");
        }
        session.wire.close().await;
    }
}

fn cancel(session: &mut Session, id: u64) {
    for direction in [quiche::Shutdown::Read, quiche::Shutdown::Write] {
        let _ = session.wire.conn.stream_shutdown(
            id,
            direction,
            h3::WireErrorCode::RequestCancelled as u64,
        );
    }
}

fn handle_event(active: &mut Active, event: h3::Event) -> io::Result<()> {
    match event {
        h3::Event::Headers { list, .. } if active.reply.is_some() => {
            let code = status(&list).map_err(io::Error::other)?;
            if (100..200).contains(&code) {
                return Ok(());
            }
            if !(200..300).contains(&code) {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("CONNECT rejected with HTTP {code}"),
                ));
            }
            active
                .reply
                .take()
                .unwrap()
                .send(Ok(()))
                .map_err(|_| disconnected())?;
        }
        h3::Event::Data if active.reply.is_none() => active.pump.readable = true,
        h3::Event::Finished if active.reply.is_none() => active.pump.finished = true,
        h3::Event::Reset(_) | h3::Event::Data | h3::Event::Finished => return Err(disconnected()),
        _ => {}
    }
    Ok(())
}

async fn serve(
    session: &mut Session,
    requests: &mut mpsc::Receiver<Request>,
    wake: &Arc<Notify>,
    first: Request,
) -> anyhow::Result<()> {
    let mut streams = HashMap::<u64, Active>::new();
    let mut next = Some(first);
    let mut draining = false;
    loop {
        loop {
            match session.h3.poll(&mut session.wire.conn) {
                Ok((_, h3::Event::GoAway)) => draining = true,
                Ok((id, event)) => {
                    if let Some(active) = streams.get_mut(&id) {
                        if let Err(e) = handle_event(active, event) {
                            if let Some(reply) = active.reply.take() {
                                let _ = reply.send(Err(e));
                            }
                            streams.remove(&id);
                            cancel(session, id);
                        }
                    }
                }
                Err(h3::Error::Done) => break,
                Err(e) => return Err(e.into()),
            }
        }
        streams.retain(|id, active| {
            if active.pump.cancelled()
                || (active.reply.is_none() && active.pump.drive(session, *id, wake).is_err())
            {
                cancel(session, *id);
                return false;
            }
            !active.pump.completed()
        });
        if let Some(r) = next.take().filter(|r| !r.reply.is_closed()) {
            let headers = [
                h3::Header::new(b":method", b"CONNECT"),
                h3::Header::new(b":authority", r.addr.to_string().as_bytes()),
            ];
            if draining {
                let _ = r.reply.send(Err(disconnected()));
            } else {
                match session
                    .h3
                    .send_request(&mut session.wire.conn, &headers, false)
                {
                    Ok(id) => {
                        streams.insert(
                            id,
                            Active {
                                reply: Some(r.reply),
                                pump: r.pump,
                            },
                        );
                    }
                    Err(
                        h3::Error::StreamBlocked
                        | h3::Error::TransportError(quiche::Error::StreamLimit),
                    ) => next = Some(r),
                    Err(e) => {
                        let _ = r.reply.send(Err(io::Error::other(e)));
                    }
                }
            }
        }
        session.wire.flush().await?;
        if draining && streams.is_empty() {
            return Ok(());
        }
        tokio::select! {
            result=session.wire.wait()=>result?,
            ()=wake.notified()=>{},
            incoming=requests.recv(),if next.is_none() => {
                let Some(r)=incoming else {return Ok(())};
                next=Some(r);
            }
        }
    }
}
