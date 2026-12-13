//! One QUIC connection, driven by one task. All protocol users share the
//! handshake, certificate pinning, UDP I/O and timer behavior.
use anyhow::{bail, ensure, Context, Result};
use boring::rand::rand_bytes;
use quiche::h3::{self, NameValue};
use socket2::SockRef;
use std::{
    io,
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    time::{sleep_until, timeout},
};

use crate::tls::{Handshake, TlsMaterial};

pub const IP_SNI: &str = "consumer-masque.cloudflareclient.com";
pub const L4_SNI: &str = "consumer-masque-proxy.cloudflareclient.com";

#[derive(Clone)]
pub struct Options {
    pub endpoint: SocketAddr,
    pub sni: String,
    pub connect_timeout: Duration,
    pub idle_timeout: Duration,
    pub keepalive: Duration,
    pub max_udp_payload: usize,
    pub discover_pmtu: bool,
    pub require_pq: bool,
}

impl Options {
    pub fn new(endpoint: SocketAddr, sni: &str) -> Self {
        Self {
            endpoint,
            sni: sni.into(),
            connect_timeout: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(90),
            keepalive: Duration::from_secs(30),
            max_udp_payload: 1452,
            discover_pmtu: true,
            require_pq: false,
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.endpoint.port() != 0 && !self.sni.is_empty() && !self.sni.contains('\0'),
            "invalid endpoint or SNI"
        );
        ensure!(
            (1350..=16383).contains(&self.max_udp_payload),
            "UDP payload cap must be between 1350 and 16383"
        );
        ensure!(
            !self.connect_timeout.is_zero(),
            "connect timeout must be positive"
        );
        ensure!(
            self.idle_timeout.as_millis() > self.keepalive.as_millis()
                && (self.keepalive.is_zero() || self.keepalive.as_millis() > 0),
            "idle timeout must exceed keepalive at QUIC millisecond precision"
        );
        Ok(())
    }
}

pub(crate) struct Session {
    pub wire: Wire,
    pub h3: h3::Connection,
    pub group: &'static str,
    pub handshake_time: Duration,
}

pub(crate) struct Wire {
    pub conn: quiche::Connection<crate::datagram::Buffers>,
    socket: UdpSocket,
    info: quiche::RecvInfo,
    send: Vec<u8>,
    recv: Vec<u8>,
    keepalive: Duration,
    last_tx: Instant,
}

impl Session {
    pub async fn connect(tls: &TlsMaterial, opts: &Options, datagrams: bool) -> Result<Self> {
        opts.validate()?;
        timeout(opts.connect_timeout, Self::establish(tls, opts, datagrams))
            .await
            .context("QUIC handshake timed out")?
    }

    async fn establish(tls: &TlsMaterial, opts: &Options, datagrams: bool) -> Result<Self> {
        let started = Instant::now();
        let (mut config, info) = tls.quic_config(opts.require_pq)?;
        config.set_application_protos(h3::APPLICATION_PROTOCOL)?;
        config.set_max_idle_timeout(opts.idle_timeout.as_millis().try_into()?);
        config.set_max_send_udp_payload_size(opts.max_udp_payload);
        config.set_max_recv_udp_payload_size(65527);
        config.discover_pmtu(opts.discover_pmtu);
        config.set_initial_max_data(10_000_000);
        config.set_initial_max_stream_data_bidi_local(1_000_000);
        config.set_initial_max_stream_data_bidi_remote(1_000_000);
        config.set_initial_max_stream_data_uni(1_000_000);
        config.set_initial_max_streams_bidi(100);
        config.set_initial_max_streams_uni(100);
        config.set_disable_active_migration(true);
        config.enable_dgram(datagrams, 256, 256);
        let mut wire = Wire::open(opts, &mut config).await?;
        wire.handshake(&info).await?;
        let group = info.check(&wire.conn, opts.require_pq)?;
        let mut settings = h3::Config::new()?;
        settings.enable_extended_connect(datagrams);
        let h3 = h3::Connection::with_transport(&mut wire.conn, &settings)?;
        let handshake_time = started.elapsed();
        log::info!(
            "QUIC established in {} ms, verified endpoint, key exchange {group}",
            handshake_time.as_millis()
        );
        Ok(Self {
            wire,
            h3,
            group,
            handshake_time,
        })
    }
}

impl Wire {
    async fn open(opts: &Options, config: &mut quiche::Config) -> Result<Self> {
        let bind = if opts.endpoint.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let socket = UdpSocket::bind(bind).await?;
        socket.connect(opts.endpoint).await?;
        let sock = SockRef::from(&socket);
        for result in [
            sock.set_recv_buffer_size(2 << 20),
            sock.set_send_buffer_size(2 << 20),
        ] {
            if let Err(e) = result {
                log::debug!("UDP buffer tuning unavailable: {e}");
            }
        }
        let local = socket.local_addr()?;
        let mut scid = [0; quiche::MAX_CONN_ID_LEN];
        rand_bytes(&mut scid)?;
        let id = quiche::ConnectionId::from_ref(&scid);
        let conn = quiche::connect_with_buffer_factory(
            Some(&opts.sni),
            &id,
            local,
            opts.endpoint,
            config,
        )?;
        Ok(Self {
            conn,
            socket,
            info: quiche::RecvInfo {
                from: opts.endpoint,
                to: local,
            },
            send: vec![0; opts.max_udp_payload],
            recv: vec![0; 65535],
            keepalive: opts.keepalive,
            last_tx: Instant::now(),
        })
    }

    async fn handshake(&mut self, info: &Handshake) -> Result<()> {
        self.flush().await?;
        while !self.conn.is_established() {
            if let Err(err) = self.wait().await {
                if let Some(reason) = info.failure() {
                    bail!("{reason}");
                }
                return Err(err.context("QUIC handshake failed"));
            }
            self.flush().await?;
        }
        Ok(())
    }

    pub fn check_open(&self) -> Result<()> {
        ensure!(!self.conn.is_timed_out(), "QUIC idle timeout");
        if self.conn.is_closed()
            || self.conn.is_draining()
            || self.conn.peer_error().is_some()
            || self.conn.local_error().is_some()
        {
            let code = self
                .conn
                .peer_error()
                .or_else(|| self.conn.local_error())
                .map(|e| e.error_code);
            bail!("QUIC connection closed (code {code:?})");
        }
        Ok(())
    }

    // Safe to cancel from select!: no state is mutated before the last await.
    pub async fn wait(&mut self) -> Result<()> {
        self.check_open()?;
        let ping = if self.keepalive.is_zero() || !self.conn.is_established() {
            None
        } else {
            self.last_tx.checked_add(self.keepalive)
        };
        let timer = self.conn.timeout_instant();
        let next = timer.into_iter().chain(ping).min();
        let alarm = async {
            match next {
                Some(time) => sleep_until(time.into()).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            result=self.socket.readable()=> {
                result?;
                self.receive()?;
            }
            ()=alarm=>{}
        }
        let now = Instant::now();
        if timer.is_some_and(|t| now >= t) {
            self.conn.on_timeout();
        }
        self.check_open()?;
        if ping.is_some_and(|t| now >= t) {
            self.conn.send_ack_eliciting()?;
            self.last_tx = now;
        }
        Ok(())
    }

    fn receive(&mut self) -> Result<()> {
        // Bound every batch so a busy UDP socket cannot starve TUN/CONNECT.
        for _ in 0..32 {
            let n = match self.socket.try_recv(&mut self.recv) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            };
            match self.conn.recv(&mut self.recv[..n], self.info) {
                Ok(_) | Err(quiche::Error::Done) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    pub async fn flush(&mut self) -> Result<()> {
        loop {
            let n = match self.conn.send(&mut self.send) {
                Ok((n, _)) => n,
                Err(quiche::Error::Done) => break,
                Err(e) => return Err(e.into()),
            };
            let packet = &self.send[..n];
            let result = match self.socket.try_send(packet) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    timeout(Duration::from_secs(2), self.socket.send(packet))
                        .await
                        .context("UDP write stalled")?
                }
                r => r,
            };
            // A PMTU probe can exceed the local link limit. Let quiche
            // observe this as a lost probe and reduce the size.
            #[cfg(target_os = "linux")]
            if result
                .as_ref()
                .is_err_and(|e| e.raw_os_error() == Some(libc::EMSGSIZE))
                && n > self.conn.max_send_udp_payload_size()
            {
                continue;
            }
            ensure!(result? == n, "short UDP write");
            self.last_tx = Instant::now();
        }
        Ok(())
    }

    pub async fn close(&mut self) {
        let _ = self
            .conn
            .close(true, h3::WireErrorCode::NoError as u64, b"");
        let _ = self.flush().await;
    }
}

pub(crate) fn status(headers: &[h3::Header]) -> Result<u16> {
    let mut fields = headers.iter().filter(|h| h.name() == b":status");
    let value = fields.next().context("missing HTTP/3 :status")?.value();
    ensure!(
        fields.next().is_none() && value.len() == 3 && value.iter().all(u8::is_ascii_digit),
        "invalid HTTP/3 :status"
    );
    Ok(std::str::from_utf8(value)?.parse()?)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::tls::{prepare_tls_material, KeyType};
    use base64::Engine;

    #[tokio::test]
    async fn silent_peer_cannot_hold_the_client_past_the_handshake_deadline() {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let key = KeyType::P256.generate().unwrap();
        let cfg:Config=serde_json::from_value(serde_json::json!({
            "private_key":base64::engine::general_purpose::STANDARD.encode(key.private_key_to_der().unwrap()),
            "endpoint_pub_key":String::from_utf8(key.public_key_to_pem().unwrap()).unwrap(),
            "endpoint_v4":"127.0.0.1","endpoint_v6":"::1","ipv4":"","ipv6":"","id":"","access_token":""
        })).unwrap();
        let opts = Options {
            connect_timeout: Duration::from_millis(80),
            ..Options::new(peer.local_addr().unwrap(), "localhost")
        };
        let start = std::time::Instant::now();
        let err = Session::connect(&prepare_tls_material(&cfg).unwrap(), &opts, true)
            .await
            .err()
            .unwrap();
        assert!(err.to_string().contains("timed out"), "{err:#}");
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}

#[cfg(test)]
#[test]
fn quic_timeout_precision_and_keepalive_policy_are_explicit() {
    let mut opts = Options::new("127.0.0.1:443".parse().unwrap(), "test");
    opts.keepalive = Duration::ZERO;
    opts.idle_timeout = Duration::from_micros(100);
    assert!(opts.validate().is_err());
    opts.idle_timeout = Duration::from_millis(80);
    assert!(opts.validate().is_ok());
    opts.keepalive = opts.idle_timeout;
    assert!(opts.validate().is_err());
}
