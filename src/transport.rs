//! One QUIC connection, driven by one task. All protocol users share the
//! handshake, certificate pinning, UDP I/O and timer behavior.
pub(crate) mod http2;
mod pacing;
use anyhow::{bail, ensure, Context, Result};
use boring::rand::rand_bytes;
use pacing::Pending;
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

#[derive(Clone, Copy, Debug, Default, clap::ValueEnum, Eq, PartialEq)]
pub enum CongestionControl {
    #[default]
    Cubic,
    Bbr2,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    #[default]
    Http3,
    Http2,
}

#[derive(Clone)]
pub struct Options {
    pub transport: Transport,
    pub endpoint: SocketAddr,
    pub sni: String,
    pub connect_timeout: Duration,
    pub idle_timeout: Duration,
    pub keepalive: Duration,
    pub max_udp_payload: usize,
    pub discover_pmtu: bool,
    pub congestion_control: CongestionControl,
    pub require_pq: bool,
}

impl Options {
    pub fn new(endpoint: SocketAddr, sni: &str) -> Self {
        Self {
            transport: Transport::default(),
            endpoint,
            sni: sni.into(),
            connect_timeout: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(90),
            keepalive: Duration::from_secs(30),
            max_udp_payload: 1452,
            discover_pmtu: true,
            congestion_control: CongestionControl::default(),
            require_pq: false,
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.endpoint.port() != 0 && !self.sni.is_empty() && !self.sni.contains('\0'),
            "invalid endpoint or SNI"
        );
        // UDP payload, PMTU and congestion control only configure HTTP/3.
        ensure!(
            self.transport == Transport::Http2 || (1350..=16383).contains(&self.max_udp_payload),
            "UDP payload cap must be between 1350 and 16383"
        );
        ensure!(
            !self.connect_timeout.is_zero(),
            "connect timeout must be positive"
        );
        ensure!(
            self.idle_timeout.as_millis() > self.keepalive.as_millis()
                && (self.keepalive.is_zero() || self.keepalive.as_millis() > 0),
            "idle timeout must exceed keepalive at millisecond precision"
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
    pending: Option<Pending>,
    release: pacing::Timer,
    paced: u64,
    max_late: Duration,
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
        config.set_cc_algorithm(match opts.congestion_control {
            CongestionControl::Cubic => quiche::CongestionControlAlgorithm::CUBIC,
            CongestionControl::Bbr2 => quiche::CongestionControlAlgorithm::Bbr2Gcongestion,
        });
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
        #[cfg(target_os = "linux")]
        if opts.discover_pmtu {
            use rustix::net::sockopt as ip;
            // Do not let local fragmentation make an oversized probe succeed.
            let (df, mtu, overhead) = if opts.endpoint.is_ipv6() {
                (
                    ip::set_ipv6_mtu_discover(&socket, ip::Ipv6PathMtuDiscovery::DO),
                    ip::ipv6_mtu(&socket),
                    48,
                )
            } else {
                (
                    ip::set_ip_mtu_discover(&socket, ip::Ipv4PathMtuDiscovery::DO),
                    ip::ip_mtu(&socket),
                    28,
                )
            };
            if let Ok(mtu) = mtu {
                let local = (mtu as usize).saturating_sub(overhead);
                ensure!(local >= 1200, "local MTU cannot carry QUIC Initial");
                config.set_max_send_udp_payload_size(opts.max_udp_payload.min(local));
            }
            if let Err(e) = df {
                log::debug!("UDP don't-fragment option unavailable: {e}");
            }
        }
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
            pending: None,
            release: pacing::Timer::default(),
            paced: 0,
            max_late: Duration::ZERO,
        })
    }

    async fn handshake(&mut self, info: &Handshake) -> Result<()> {
        self.flush()?;
        while !self.conn.is_established() {
            if let Err(err) = self.wait().await {
                if let Some(reason) = info.failure() {
                    bail!("{reason}");
                }
                return Err(err.context("QUIC handshake failed"));
            }
            self.flush()?;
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

    // A losing branch may arm a timer but never consumes a packet or
    // discards a pending write. The next poll resumes at the same deadline.
    pub async fn wait(&mut self) -> Result<()> {
        self.check_open()?;
        let ping =
            if self.pending.is_some() || self.keepalive.is_zero() || !self.conn.is_established() {
                None
            } else {
                self.last_tx.checked_add(self.keepalive)
            };
        let timer = self.conn.timeout_instant();
        let pending = self.pending;
        let blocked = pending.and_then(|p| p.blocked_until);
        let next = timer.into_iter().chain(ping).chain(blocked).min();
        let alarm = async {
            match next {
                Some(time) => sleep_until(time.into()).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            result = self.socket.readable() => {
                result?;
                self.receive()?;
            }
            () = alarm => {}
            result = Self::wait_for_send(&self.socket, &mut self.release, pending) => result?,
        }
        let now = Instant::now();
        ensure!(blocked.is_none_or(|t| now < t), "UDP write stalled");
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

    async fn wait_for_send(
        socket: &UdpSocket,
        timer: &mut pacing::Timer,
        pending: Option<Pending>,
    ) -> io::Result<()> {
        match pending {
            Some(p) if p.blocked_until.is_some() => socket.writable().await,
            Some(p) => {
                timer.wait(p.at).await;
                Ok(())
            }
            None => std::future::pending().await,
        }
    }

    // Do not call conn.send() again until the previous bytes have left the
    // shared send buffer. Return to the driver instead of sleeping in flush.
    pub fn flush(&mut self) -> Result<()> {
        loop {
            let fresh = self.pending.is_none();
            let mut packet = match self.pending.take() {
                Some(pending) => pending,
                None => match self.conn.send(&mut self.send) {
                    Ok((len, info)) => Pending {
                        len,
                        at: info.at,
                        blocked_until: None,
                    },
                    Err(quiche::Error::Done) => return Ok(()),
                    Err(e) => return Err(e.into()),
                },
            };
            let now = Instant::now();
            if packet.at > now {
                self.paced += u64::from(fresh);
                self.pending = Some(packet);
                return Ok(());
            }
            ensure!(
                packet.blocked_until.is_none_or(|end| now < end),
                "UDP write stalled"
            );
            let n = packet.len;
            let result = self.socket.try_send(&self.send[..n]);
            if result
                .as_ref()
                .is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock)
            {
                packet
                    .blocked_until
                    .get_or_insert(now + Duration::from_secs(2));
                self.pending = Some(packet);
                return Ok(());
            }
            // The recovery limit may already include the current probe.
            // Only treat probes above the validated path MTU as lost.
            #[cfg(target_os = "linux")]
            if result
                .as_ref()
                .is_err_and(|e| e.raw_os_error() == Some(libc::EMSGSIZE))
                && self
                    .conn
                    .path_stats()
                    .any(|path| path.active && n > path.pmtu)
            {
                continue;
            }
            ensure!(result? == n, "short UDP write");
            self.last_tx = Instant::now();
            self.max_late = self
                .max_late
                .max(self.last_tx.saturating_duration_since(packet.at));
        }
    }

    pub async fn close(&mut self) {
        if self.paced > 0 {
            log::debug!(
                "QUIC paced_packets={} max_send_lag_us={}",
                self.paced,
                self.max_late.as_micros()
            );
        }
        if self.conn.is_closed() || self.conn.is_draining() {
            self.pending = None;
            return;
        }
        let _ = self
            .conn
            .close(true, h3::WireErrorCode::NoError as u64, b"");
        // Bound graceful shutdown even if the UDP socket stays full.
        let _ = timeout(Duration::from_millis(100), async {
            loop {
                self.flush()?;
                if self.pending.is_none() {
                    return anyhow::Ok(());
                }
                Self::wait_for_send(&self.socket, &mut self.release, self.pending).await?;
            }
        })
        .await;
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

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires a fresh network namespace to lower the route MTU"]
    async fn linux_mtu_shrinks_after_socket_creation() -> Result<()> {
        use crate::tunnel::offline::{ip, isolated};
        isolated().await?;
        let mut peer = crate::test_peer::Peer::start(true, true).await?;
        peer.options.max_udp_payload = 1600;
        let (mut cfg, info) = peer.tls.quic_config(false)?;
        cfg.set_application_protos(h3::APPLICATION_PROTOCOL)?;
        cfg.set_max_send_udp_payload_size(peer.options.max_udp_payload);
        cfg.discover_pmtu(true);
        cfg.set_initial_max_streams_uni(100);
        cfg.set_initial_max_stream_data_uni(1_000_000);
        cfg.set_initial_max_data(10_000_000);
        let mut wire = Wire::open(&peer.options, &mut cfg).await?;
        ip(&["link", "set", "lo", "mtu", "1500"]).await?;
        timeout(Duration::from_secs(8), async {
            wire.handshake(&info).await?;
            info.check(&wire.conn, false)?;
            while wire.conn.pmtu().is_none() {
                wire.flush()?;
                wire.wait().await?;
            }
            anyhow::Ok(())
        })
        .await??;
        ensure!(
            (1326..=1472).contains(&wire.conn.pmtu().unwrap()),
            "incorrect probe limit"
        );
        wire.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn a_delayed_datagram_is_neither_overwritten_nor_replayed() -> Result<()> {
        let receiver = UdpSocket::bind("127.0.0.1:0").await?;
        let opts = Options::new(receiver.local_addr()?, "localhost");
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION)?;
        config.set_application_protos(h3::APPLICATION_PROTOCOL)?;
        let mut wire = Wire::open(&opts, &mut config).await?;
        wire.socket.writable().await?;
        let at = Instant::now() + Duration::from_millis(60);
        wire.send[..4].copy_from_slice(b"test");
        wire.pending = Some(Pending {
            len: 4,
            at,
            blocked_until: None,
        });
        // Simulate application activity repeatedly calling flush while waiting.
        for _ in 0..8 {
            wire.flush()?;
            assert_eq!(&wire.send[..4], b"test");
        }
        let mut buf = [0; 1500];
        assert_eq!(
            receiver.try_recv(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        tokio::select! {
            biased;
            r = wire.wait() => anyhow::bail!("unexpected early event {r:?}"),
            () = tokio::task::yield_now() => {}
        }
        assert_eq!(wire.pending.unwrap().at, at);
        timeout(Duration::from_secs(1), async {
            while wire.pending.is_some() {
                wire.wait().await?;
                wire.flush()?;
            }
            anyhow::Ok(())
        })
        .await??;
        assert!(Instant::now() >= at);
        let n = timeout(Duration::from_millis(200), receiver.recv(&mut buf)).await??;
        assert_eq!(&buf[..n], b"test");
        wire.flush()?;
        while let Ok(n) = receiver.try_recv(&mut buf) {
            assert_ne!(&buf[..n], b"test");
        }
        Ok(())
    }

    #[tokio::test]
    async fn pending_write_deadline_and_shutdown_are_bounded() -> Result<()> {
        let receiver = UdpSocket::bind("127.0.0.1:0").await?;
        let opts = Options::new(receiver.local_addr()?, "localhost");
        let mut cfg = quiche::Config::new(quiche::PROTOCOL_VERSION)?;
        cfg.set_application_protos(h3::APPLICATION_PROTOCOL)?;
        let mut wire = Wire::open(&opts, &mut cfg).await?;
        wire.pending = Some(Pending {
            len: 1,
            at: Instant::now(),
            blocked_until: Some(Instant::now()),
        });
        assert!(wire.flush().unwrap_err().to_string().contains("stalled"));
        wire.pending = Some(Pending {
            len: 1,
            at: Instant::now() + Duration::from_secs(10),
            blocked_until: None,
        });
        timeout(Duration::from_millis(500), wire.close()).await?;
        Ok(())
    }

    #[tokio::test]
    async fn cubic_stays_the_default_and_bbr2_is_opt_in() -> Result<()> {
        let mut peer = crate::test_peer::Peer::start(true, false).await?;
        assert_eq!(peer.options.congestion_control, CongestionControl::Cubic);
        for strategy in [CongestionControl::Cubic, CongestionControl::Bbr2] {
            peer.options.congestion_control = strategy;
            let mut session = Session::connect(&peer.tls, &peer.options, false).await?;
            assert_eq!(
                session.wire.conn.gcongestion_enabled(),
                Some(strategy == CongestionControl::Bbr2)
            );
            session.wire.close().await;
        }
        Ok(())
    }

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
