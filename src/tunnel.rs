//! Native CONNECT-IP over HTTP/3. The driver owns both ends, so cancellation
//! cannot leave a reader, a stats task or an extra network connection behind.
use std::{
    io,
    pin::Pin,
    task::Poll,
    time::{Duration, Instant},
};

use anyhow::{bail, ensure, Context, Result};
use quiche::h3::{self, Header};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    time::timeout,
};

use crate::{
    datagram::{parse_datagram, Datagram, Prefix},
    icmp, packet,
    tls::TlsMaterial,
    transport::{status, Options, Session},
};

#[cfg(feature = "netstack")]
mod probe;
#[cfg(feature = "netstack")]
pub use probe::Probe;

pub struct Tunnel {
    session: Session,
    stream: u64,
    prefix: Prefix,
    link: IpLink,
    established: bool,
    started: Instant,
    stats: Stats,
}

#[derive(Default, Debug)]
struct Stats {
    tx: u64,
    rx: u64,
    tx_bytes: u64,
    rx_bytes: u64,
    invalid: u64,
    filtered: u64,
    too_big: u64,
    congested: u64,
}

/// A packet which has not yet been given to QUIC. Never retry a datagram
/// after it has been accepted by QUIC (it may have been delivered).
struct PendingPacket {
    frame: Datagram,
    len: usize,
    since: Instant,
}

#[derive(Debug, thiserror::Error)]
#[error("TUN I/O: {0}")]
struct DeviceError(#[from] io::Error);

/// Validated inner IP policy. Native TUN clients can process Packet Too
/// Big notifications. Userspace MSS is fixed for the life of the socket.
#[derive(Clone, Copy, Debug)]
pub struct IpLink {
    mtu: usize,
    minimum: usize,
    ipv4: bool,
    ipv6: bool,
}

impl Default for IpLink {
    fn default() -> Self {
        Self {
            mtu: 1280,
            minimum: 1280,
            ipv4: true,
            ipv6: true,
        }
    }
}

impl IpLink {
    pub fn native(mtu: usize, ipv4: bool, ipv6: bool) -> Result<Self> {
        ensure!(ipv4 || ipv6, "both IP families disabled");
        ensure!((68..=65535).contains(&mtu), "TUN MTU must be in 68..65535");
        ensure!(!ipv6 || mtu >= 1280, "IPv6 requires MTU >= 1280");
        Ok(Self {
            mtu,
            minimum: if ipv6 { 1280 } else { 68 },
            ipv4,
            ipv6,
        })
    }

    #[cfg(feature = "netstack")]
    pub fn userspace(mtu: usize, ipv4: bool, ipv6: bool) -> Result<Self> {
        ensure!(
            (576..=1280).contains(&mtu),
            "userspace MTU must be in 576..1280"
        );
        Ok(Self {
            minimum: mtu,
            ..Self::native(mtu, ipv4, ipv6)?
        })
    }

    fn disabled(self, packet: &[u8]) -> bool {
        match packet.first().map(|first| first >> 4) {
            Some(4) => !self.ipv4,
            Some(6) => !self.ipv6,
            _ => false,
        }
    }
}

async fn read_first(
    dev: &mut (impl AsyncRead + Unpin),
    mtu: usize,
) -> Result<Option<PendingPacket>> {
    let mut frame = Datagram::for_tun(mtu);
    let len = dev.read(frame.payload_mut()).await.map_err(DeviceError)?;
    if len == 0 {
        return Err(DeviceError(io::ErrorKind::UnexpectedEof.into()).into());
    }
    Ok(Some(PendingPacket {
        frame,
        len,
        since: Instant::now(),
    }))
}

// Poll exactly once. In particular, never wait for a second IP packet to
// fill a QUIC packet. A busy TUN also yields to UDP after a bounded burst.
async fn read_ready(
    dev: &mut (impl AsyncRead + Unpin),
    frame: &mut Datagram,
) -> Result<Option<usize>> {
    std::future::poll_fn(|cx| {
        let mut buf = ReadBuf::new(frame.payload_mut());
        Poll::Ready(match Pin::new(&mut *dev).poll_read(cx, &mut buf) {
            Poll::Pending => Ok(None),
            Poll::Ready(Err(e)) => Err(DeviceError(e).into()),
            Poll::Ready(Ok(())) if buf.filled().is_empty() => {
                Err(DeviceError(io::ErrorKind::UnexpectedEof.into()).into())
            }
            Poll::Ready(Ok(())) => Ok(Some(buf.filled().len())),
        })
    })
    .await
}

async fn write_packet(dev: &mut (impl AsyncWrite + Unpin), packet: &[u8]) -> Result<()> {
    // A second write would inject a second, corrupt IP packet.
    let n = timeout(Duration::from_secs(3), dev.write(packet))
        .await
        .map_err(|_| DeviceError(io::ErrorKind::TimedOut.into()))?
        .map_err(DeviceError)?;
    if n != packet.len() {
        return Err(DeviceError(io::ErrorKind::WriteZero.into()).into());
    }
    Ok(())
}

impl Tunnel {
    pub async fn connect(tls: &TlsMaterial, opts: &Options, link: IpLink) -> Result<Self> {
        timeout(opts.connect_timeout, Self::open(tls, opts, link))
            .await
            .context("CONNECT-IP timed out")?
    }

    async fn open(tls: &TlsMaterial, opts: &Options, link: IpLink) -> Result<Self> {
        let started = Instant::now();
        let mut session = Session::connect(tls, opts, true).await?;
        let request = [
            Header::new(b":method", b"CONNECT"),
            Header::new(b":protocol", b"cf-connect-ip"),
            Header::new(b":scheme", b"https"),
            Header::new(b":authority", b"cloudflareaccess.com"),
            Header::new(b":path", b"/"),
            Header::new(b"capsule-protocol", b"?1"),
            Header::new(b"user-agent", b""),
        ];
        let stream = session
            .h3
            .send_request(&mut session.wire.conn, &request, false)?;
        let mut tunnel = Self {
            session,
            stream,
            prefix: Prefix::new(stream / 4)?,
            link,
            established: false,
            started,
            stats: Stats::default(),
        };
        loop {
            tunnel.control()?;
            tunnel.session.wire.flush().await?;
            let session = &tunnel.session;
            if tunnel.established && session.h3.peer_settings_raw().is_some() {
                ensure!(
                    session.h3.dgram_enabled_by_peer(&session.wire.conn),
                    "peer does not support H3 DATAGRAM"
                );
                if tunnel.ip_limit()? >= link.minimum {
                    return Ok(tunnel);
                }
                // quiche starts discovery at 1200 bytes. Wait for the probe,
                // including for a fixed-MSS IPv4 userspace connection.
                ensure!(
                    opts.discover_pmtu && session.wire.conn.pmtu().is_none(),
                    "path cannot carry a {}-byte inner packet",
                    link.minimum
                );
            }
            tunnel.session.wire.wait().await?;
        }
    }

    pub fn ip_limit(&self) -> Result<usize> {
        let n = self
            .session
            .wire
            .conn
            .dgram_max_writable_len()
            .context("QUIC datagrams unavailable")?;
        Ok(self.prefix.ip_limit(n))
    }

    pub fn key_exchange(&self) -> &'static str {
        self.session.group
    }
    pub fn handshake_time(&self) -> Duration {
        self.session.handshake_time
    }
    pub fn path_mtu(&self) -> Option<usize> {
        self.session.wire.conn.pmtu()
    }

    fn control(&mut self) -> Result<()> {
        let session = &mut self.session;
        let conn = &mut session.wire.conn;
        while let Some(event) = conn.path_event_next() {
            if let quiche::PathEvent::PmtuUpdated { pmtu, .. } = event {
                log::debug!("path UDP payload limit changed to {pmtu}");
            }
        }
        loop {
            let (sid, event) = match session.h3.poll(conn) {
                Ok(event) => event,
                Err(h3::Error::Done) => break,
                Err(e) => return Err(e.into()),
            };
            match event {
                h3::Event::Headers { list, .. } if sid == self.stream && !self.established => {
                    let code = status(&list)?;
                    if (100..200).contains(&code) {
                        continue;
                    }
                    ensure!(
                        (200..300).contains(&code),
                        "CONNECT-IP rejected with HTTP {code}"
                    );
                    self.established = true;
                }
                h3::Event::Data => {
                    // The tunnel addresses are provisioned out of band. Drain
                    // capsules so a peer can't block flow control on this stream.
                    let mut scratch = [0; 4096];
                    loop {
                        match session.h3.recv_body(conn, sid, &mut scratch) {
                            Ok(0) | Err(h3::Error::Done) => break,
                            Ok(_) => {}
                            Err(e) => return Err(e.into()),
                        }
                    }
                }
                h3::Event::Finished | h3::Event::Reset(_) if sid == self.stream => {
                    bail!("CONNECT-IP stream closed")
                }
                h3::Event::GoAway => bail!("HTTP/3 peer sent GOAWAY"),
                _ => {}
            }
        }
        session.wire.check_open()
    }

    async fn submit(
        &mut self,
        dev: &mut (impl AsyncWrite + Unpin),
        mut packet: PendingPacket,
        cap: usize,
    ) -> Result<()> {
        let payload = &mut packet.frame.payload_mut()[..packet.len];
        if self.link.disabled(payload) {
            self.stats.filtered += 1;
            return Ok(());
        }
        if packet.len > cap {
            if packet::validate_incoming(payload).is_err() {
                self.stats.invalid += 1;
                return Ok(());
            }
            self.stats.too_big += 1;
            if let Some(error) = icmp::compose_icmp_too_large(payload, u16::try_from(cap)?) {
                write_packet(dev, &error).await?;
            }
            return Ok(());
        }
        if packet::prepare_outgoing(payload).is_err() {
            self.stats.invalid += 1;
            return Ok(());
        }
        packet.frame.finish(&self.prefix, packet.len);
        match self.session.wire.conn.dgram_send_buf(packet.frame) {
            Ok(()) => {
                self.stats.tx += 1;
                self.stats.tx_bytes += packet.len as u64;
            }
            Err(quiche::Error::Done) => self.stats.congested += 1,
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    async fn drain(&mut self, dev: &mut (impl AsyncWrite + Unpin)) -> Result<()> {
        let conn = &mut self.session.wire.conn;
        loop {
            let frame = match conn.dgram_recv_buf() {
                Ok(frame) => frame,
                Err(quiche::Error::Done) => break,
                Err(e) => return Err(e.into()),
            };
            let Some(payload) = parse_datagram(frame.as_ref(), self.stream / 4)
                .filter(|p| packet::validate_incoming(p).is_ok())
            else {
                self.stats.invalid += 1;
                continue;
            };
            if self.link.disabled(payload) {
                self.stats.filtered += 1;
                continue;
            }
            write_packet(dev, payload).await?;
            self.stats.rx += 1;
            self.stats.rx_bytes += payload.len() as u64;
        }
        Ok(())
    }

    fn report(&self) {
        let q = self.session.wire.conn.stats();
        let s = &self.stats;
        log::info!("tunnel uptime={}s tx={} tx_bytes={} rx={} rx_bytes={} invalid={} filtered={} too_big={} queue_drops={} lost={} retrans={} udp_pmtu={:?}",
            self.started.elapsed().as_secs(),s.tx,s.tx_bytes,s.rx,s.rx_bytes,s.invalid,s.filtered,s.too_big,s.congested,q.lost,q.retrans,self.path_mtu());
    }

    async fn forward(
        &mut self,
        dev: &mut (impl AsyncRead + AsyncWrite + Unpin),
        pending: &mut Option<PendingPacket>,
        stats_period: Duration,
    ) -> Result<()> {
        let mtu = self.link.mtu;
        let mut tick = tokio::time::interval(if stats_period.is_zero() {
            Duration::from_secs(3600)
        } else {
            stats_period
        });
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.reset();
        let mut next = Datagram::for_tun(mtu);
        loop {
            self.control()?;
            let cap = self.ip_limit()?.min(mtu);
            if cap < self.link.minimum {
                bail!(
                    "path MTU fell below the minimum inner payload of {} bytes",
                    self.link.minimum
                );
            }
            if let Some(frame) = pending.take() {
                const BURST: usize = 16;
                let since = frame.since;
                self.submit(dev, frame, cap).await?;
                for _ in 1..BURST {
                    if self.session.wire.conn.is_dgram_send_queue_full() {
                        break;
                    }
                    let Some(len) = read_ready(dev, &mut next).await? else {
                        break;
                    };
                    let frame = std::mem::replace(&mut next, Datagram::for_tun(mtu));
                    self.submit(dev, PendingPacket { frame, len, since }, cap)
                        .await?;
                }
            }
            // Flush before waiting: the very first DNS query may be the
            // only packet this application ever submits.
            self.session.wire.flush().await?;
            self.drain(dev).await?;
            let can_read = !self.session.wire.conn.is_dgram_send_queue_full();
            tokio::select! {
                r=self.session.wire.wait()=>r?,
                r=dev.read(next.payload_mut()),if can_read=>{
                    let len=r.map_err(DeviceError)?;
                    if len==0{return Err(DeviceError(io::ErrorKind::UnexpectedEof.into()).into());}
                    *pending=Some(PendingPacket{frame:next,len,since:Instant::now()});
                    next=Datagram::for_tun(mtu);
                }
                _=tick.tick(),if !stats_period.is_zero()=>self.report(),
            }
        }
    }

    pub async fn close(&mut self) {
        self.session.wire.close().await;
    }
}

/// Policy for the lifetime of a TUN interface (not an individual connection).
pub struct TunnelOptions {
    pub link: IpLink,
    pub always_reconnect: bool,
    pub reconnect_delay: Duration,
    pub stats_period: Duration,
    pub hooks: Option<Hooks>,
}

impl Default for TunnelOptions {
    fn default() -> Self {
        Self {
            link: IpLink::default(),
            always_reconnect: false,
            reconnect_delay: Duration::from_secs(1),
            stats_period: Duration::from_secs(30),
            hooks: None,
        }
    }
}

pub struct Hooks {
    pub mode: &'static str,
    pub connect: Option<std::path::PathBuf>,
    pub disconnect: Option<std::path::PathBuf>,
    pub interface: String,
    pub ipv4: String,
    pub ipv6: String,
}

impl Hooks {
    async fn run(&self, connected: bool, opts: &Options) {
        let (event, path) = if connected {
            ("connect", &self.connect)
        } else {
            ("disconnect", &self.disconnect)
        };
        let Some(path) = path else {
            return;
        };
        // Do not pass through proxy credentials or the enrollment token.
        let result = timeout(
            Duration::from_secs(5),
            tokio::process::Command::new(path)
                .kill_on_drop(true)
                .stdin(std::process::Stdio::null())
                .env_clear()
                .env(
                    "PATH",
                    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                )
                .env("USQUE_EVENT", event)
                .env("USQUE_MODE", self.mode)
                .env("USQUE_IPV4", &self.ipv4)
                .env("USQUE_IPV6", &self.ipv6)
                .env("USQUE_IFACE", &self.interface)
                .env("USQUE_ENDPOINT", opts.endpoint.to_string())
                .status(),
        )
        .await;
        if !matches!(result, Ok(Ok(s)) if s.success()) {
            log::warn!("{event} hook failed or timed out: {result:?}");
        }
    }
}

pub async fn maintain(
    dev: &mut (impl AsyncRead + AsyncWrite + Unpin),
    tls: &TlsMaterial,
    opts: &Options,
    cfg: &TunnelOptions,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<()> {
    opts.validate()?;
    tokio::pin!(shutdown);
    let mut pending: Option<PendingPacket> = None;
    let mut delay = cfg.reconnect_delay.max(Duration::from_millis(50));
    let max_delay = delay.max(Duration::from_secs(30));
    loop {
        if pending
            .as_ref()
            .is_some_and(|p| p.since.elapsed() >= opts.connect_timeout)
        {
            log::warn!("expired pending packet after connection failure");
            pending = None;
        }
        if pending.is_none() && !cfg.always_reconnect {
            log::info!("waiting for TUN traffic");
            pending = tokio::select! {
                ()=&mut shutdown=>return Ok(()),
                packet=read_first(dev,cfg.link.mtu)=>packet?,
            };
        }
        if pending
            .as_mut()
            .is_some_and(|p| cfg.link.disabled(&p.frame.payload_mut()[..p.len]))
        {
            pending = None;
            continue;
        }
        let attempt = tokio::select! {
            ()=&mut shutdown=>return Ok(()),
            tunnel=Tunnel::connect(tls,opts,cfg.link)=>tunnel,
        };
        match attempt {
            Ok(mut tunnel) => {
                log::info!(
                    "CONNECT-IP established, max IP datagram {} bytes",
                    tunnel.ip_limit()?
                );
                if let Some(hooks) = &cfg.hooks {
                    hooks.run(true, opts).await;
                }
                if pending
                    .as_ref()
                    .is_some_and(|p| p.since.elapsed() >= opts.connect_timeout)
                {
                    log::warn!("expired pending packet during connection setup");
                    pending = None;
                }
                let end = tokio::select! {
                    ()=&mut shutdown=>Ok(()),
                    r=tunnel.forward(dev,&mut pending,cfg.stats_period)=>r,
                };
                tunnel.report();
                tunnel.close().await;
                if let Some(hooks) = &cfg.hooks {
                    hooks.run(false, opts).await;
                }
                match end {
                    Ok(()) => return Ok(()),
                    Err(e) if e.is::<DeviceError>() => return Err(e),
                    Err(e) => log::warn!("tunnel disconnected: {e:#}"),
                }
                if tunnel.stats.rx > 0 || tunnel.started.elapsed() >= Duration::from_secs(30) {
                    delay = cfg.reconnect_delay.max(Duration::from_millis(50));
                }
            }
            Err(err) => log::warn!("could not connect: {err:#}"),
        }
        tokio::select! {
            ()=&mut shutdown=>return Ok(()),
            ()=tokio::time::sleep(delay)=>{}
        }
        delay = delay.saturating_mul(2).min(max_delay);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_peer::Peer;
    use quiche::h3::NameValue;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn a_single_cold_packet_crosses_connect_ip_without_a_second_event() -> anyhow::Result<()>
    {
        let mut peer = Peer::start(true, true).await?;
        peer.options.require_pq = true;
        let mut tun = Tunnel::connect(&peer.tls, &peer.options, IpLink::default()).await?;
        assert_eq!(tun.key_exchange(), "X25519MLKEM768");
        let headers = peer.requests.recv().await.unwrap();
        assert!(headers
            .iter()
            .any(|h| h.name() == b":protocol" && h.value() == b"cf-connect-ip"));
        let (mut client, mut device) = tokio::io::duplex(4096);
        let mut pkt = vec![0u8; 1280];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&1240u16.to_be_bytes());
        pkt[7] = 64;
        client.write_all(&pkt).await?;
        let mut first = read_first(&mut device, 1280).await?;
        let mut reply = vec![0; 1280];
        tokio::select! {
            r=tun.forward(&mut device,&mut first,Duration::ZERO)=>panic!("early disconnect {r:?}"),
            r=tokio::time::timeout(Duration::from_secs(1),client.read_exact(&mut reply))=>{r??;}
        }
        pkt[7] = 63;
        assert_eq!(reply, pkt);
        assert!(first.is_none());
        Ok(())
    }
}

#[cfg(test)]
#[tokio::test]
async fn closed_tun_exits_instead_of_starting_a_reconnect_loop() -> Result<()> {
    let peer = crate::test_peer::Peer::start(true, true).await?;
    let (client, mut device) = tokio::io::duplex(1024);
    drop(client);
    let cfg = TunnelOptions::default();
    let err = timeout(
        Duration::from_millis(500),
        maintain(
            &mut device,
            &peer.tls,
            &peer.options,
            &cfg,
            std::future::pending(),
        ),
    )
    .await?
    .unwrap_err();
    assert!(err.to_string().contains("TUN I/O"));
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn untrusted_quic_server_gets_no_connect_request() -> Result<()> {
    let mut peer = crate::test_peer::Peer::start(false, true).await?;
    let err = Tunnel::connect(&peer.tls, &peer.options, IpLink::default())
        .await
        .err()
        .context("unexpected success")?;
    assert!(format!("{err:#}").contains("pinned"), "{err:#}");
    assert!(peer.requests.try_recv().is_err());
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn ready_small_packets_share_quic_packets_without_waiting_for_another_read() -> Result<()> {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::ReadBuf;
    struct Burst {
        next: u8,
        tx: tokio::sync::mpsc::UnboundedSender<u8>,
    }
    impl AsyncRead for Burst {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.next == 16 {
                return Poll::Pending;
            }
            let mut pkt = [0; 60];
            pkt[0] = 0x45;
            pkt[3] = 60;
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[59] = self.next;
            self.next += 1;
            buf.put_slice(&pkt);
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for Burst {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            assert_eq!(buf.len(), 60);
            assert_eq!(buf[8], 63);
            self.tx.send(buf[59]).unwrap();
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let peer = crate::test_peer::Peer::start(true, true).await?;
    let mut tun = Tunnel::connect(&peer.tls, &peer.options, IpLink::default()).await?;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut dev = Burst { next: 0, tx };
    let mut first = read_first(&mut dev, 1280).await?;
    let before = tun.session.wire.conn.stats().sent;
    tokio::select! {
        r=tun.forward(&mut dev,&mut first,Duration::ZERO)=>panic!("early disconnect {r:?}"),
        r=timeout(Duration::from_secs(2),async{
            for i in 0..16 {assert_eq!(rx.recv().await, Some(i));}
        })=>r?,
    }
    let sent = tun.session.wire.conn.stats().sent - before;
    assert!(
        sent < 8,
        "expected coalesced DATAGRAMs, sent {sent} packets"
    );
    assert_eq!(tun.stats.rx, 16);
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn disabled_family_does_not_trigger_a_connection() -> Result<()> {
    let mut peer = crate::test_peer::Peer::start(true, true).await?;
    let (mut user, mut tun) = tokio::io::duplex(1024);
    let mut packet = [0; 40];
    packet[0] = 0x60;
    packet[7] = 64;
    user.write_all(&packet).await?;
    let settings = TunnelOptions {
        link: IpLink::native(1280, true, false)?,
        ..TunnelOptions::default()
    };
    maintain(
        &mut tun,
        &peer.tls,
        &peer.options,
        &settings,
        tokio::time::sleep(Duration::from_millis(100)),
    )
    .await?;
    assert!(peer.requests.try_recv().is_err());
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn pq_is_opportunistic_unless_required_and_datagram_support_is_mandatory() -> Result<()> {
    for strict in [false, true] {
        let mut peer = crate::test_peer::Peer::with_groups(true, true, Some("X25519")).await?;
        peer.options.require_pq = strict;
        peer.options.connect_timeout = Duration::from_millis(600);
        let result = Tunnel::connect(&peer.tls, &peer.options, IpLink::default()).await;
        if strict {
            assert!(result.is_err());
            assert!(peer.requests.try_recv().is_err());
        } else {
            let mut tunnel = result?;
            assert_eq!(tunnel.key_exchange(), "X25519");
            tunnel.close().await;
        }
    }
    let peer = crate::test_peer::Peer::start(true, false).await?;
    let error = Tunnel::connect(&peer.tls, &peer.options, IpLink::default())
        .await
        .err()
        .context("no datagram support")?;
    assert!(error.to_string().contains("DATAGRAM"), "{error}");
    Ok(())
}
