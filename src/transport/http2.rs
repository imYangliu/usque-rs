//! Pinned HTTP/2 sessions shared by CONNECT-IP and TCP CONNECT.
use super::Options;
use crate::tls::TlsMaterial;
use anyhow::Result;
use bytes::Bytes;
use h2::{client, Ping, PingPong, RecvStream, SendStream};
use std::{
    future::poll_fn,
    io,
    sync::{Arc, Mutex},
    task::{ready, Context, Poll},
    time::Duration,
};
use tokio::{
    task::JoinHandle,
    time::{sleep_until, Instant},
};

pub(crate) struct Session {
    sender: client::SendRequest<Bytes>,
    pub driver: Arc<Driver>,
    pub group: &'static str,
    pub handshake_time: Duration,
}

// Keep the TCP connection alive while accepted streams drain after GOAWAY.
// The task itself never holds a reference to this guard.
pub(crate) struct Driver {
    task: JoinHandle<()>,
    activity: Arc<Mutex<Instant>>,
}

impl Driver {
    fn touch(&self) {
        *self.activity.lock().unwrap() = Instant::now();
    }

    #[cfg(feature = "l4")]
    pub fn closed(&self) -> bool {
        self.task.is_finished()
    }

    pub fn abort(&self) {
        self.task.abort();
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        self.abort();
    }
}

async fn timers(
    mut ping: PingPong,
    activity: Arc<Mutex<Instant>>,
    idle: Duration,
    keepalive: Duration,
) -> Result<()> {
    let mut awaiting = false;
    loop {
        let last = *activity.lock().unwrap();
        let send = !awaiting && !keepalive.is_zero();
        let deadline = last + if send { keepalive } else { idle };
        tokio::select! {
            result = poll_fn(|cx| ping.poll_pong(cx)), if awaiting => {
                result?;
                *activity.lock().unwrap() = Instant::now();
                awaiting = false;
            }
            () = sleep_until(deadline) => {
                if *activity.lock().unwrap() != last {
                    continue;
                }
                anyhow::ensure!(send && last.elapsed() < idle, "HTTP/2 idle timeout");
                ping.send_ping(Ping::opaque())?;
                awaiting = true;
            }
        }
    }
}

impl Session {
    pub async fn connect(tls: &TlsMaterial, opts: &Options) -> Result<Self> {
        opts.validate()?;
        let start = Instant::now();
        let (stream, group) = tls.connect_h2(opts).await?;
        let (sender, mut conn) = client::Builder::new()
            .enable_push(false)
            .initial_connection_window_size(4 << 20)
            .initial_window_size(256 << 10)
            .handshake(stream)
            .await?;
        let ping = conn.ping_pong().expect("first ping handle");
        let activity = Arc::new(Mutex::new(Instant::now()));
        let timer = timers(ping, activity.clone(), opts.idle_timeout, opts.keepalive);
        let task = tokio::spawn(async move {
            tokio::select! {
                result = conn => if let Err(e) = result { log::debug!("HTTP/2 closed: {e}"); },
                result = timer => if let Err(e) = result { log::debug!("HTTP/2 timer: {e}"); }
            }
        });
        let handshake_time = start.elapsed();
        log::info!(
            "HTTP/2 established to {} in {} ms, verified endpoint, key exchange {group}",
            opts.endpoint,
            handshake_time.as_millis()
        );
        Ok(Self {
            sender,
            driver: Arc::new(Driver { task, activity }),
            group,
            handshake_time,
        })
    }

    pub async fn submit(&mut self, request: http::Request<()>) -> Result<Pending, h2::Error> {
        poll_fn(|cx| self.sender.poll_ready(cx)).await?;
        let (response, send) = self.sender.send_request(request, false)?;
        self.driver.touch();
        Ok(Pending {
            response,
            send,
            driver: self.driver.clone(),
        })
    }
}

pub(crate) struct Pending {
    response: client::ResponseFuture,
    send: SendStream<Bytes>,
    driver: Arc<Driver>,
}

impl Pending {
    pub async fn accept(self) -> io::Result<Channel> {
        let response = self.response.await.map_err(io::Error::other)?;
        if !response.status().is_success() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("CONNECT rejected with HTTP {}", response.status()),
            ));
        }
        self.driver.touch();
        Ok(Channel {
            recv: response.into_body(),
            send: self.send,
            driver: self.driver,
        })
    }
}

pub(crate) struct Channel {
    recv: RecvStream,
    pub send: SendStream<Bytes>,
    pub driver: Arc<Driver>,
}

impl Channel {
    pub fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Bytes>>> {
        loop {
            let Some(chunk) = ready!(self.recv.poll_data(cx)) else {
                return Poll::Ready(Ok(None));
            };
            let chunk = chunk.map_err(io::Error::other)?;
            self.recv
                .flow_control()
                .release_capacity(chunk.len())
                .map_err(io::Error::other)?;
            if !chunk.is_empty() {
                self.driver.touch();
                return Poll::Ready(Ok(Some(chunk)));
            }
        }
    }

    pub fn poll_capacity(
        &mut self,
        cx: &mut Context<'_>,
        desired: usize,
    ) -> Poll<io::Result<usize>> {
        self.send.reserve_capacity(desired);
        let mut n = self.send.capacity();
        while n == 0 {
            n = ready!(self.send.poll_capacity(cx))
                .ok_or(io::ErrorKind::BrokenPipe)?
                .map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(n.min(desired)))
    }

    pub fn write(&mut self, bytes: Bytes, fin: bool) -> io::Result<()> {
        self.send.send_data(bytes, fin).map_err(io::Error::other)?;
        self.driver.touch();
        Ok(())
    }
}
