//! CONNECT-IP over HTTP/3 and HTTP/2. The driver owns both ends, so cancellation
//! cannot leave a reader, a stats task or an extra network connection behind.
use std::{
    io,
    time::{Duration, Instant},
};

use anyhow::{bail, ensure, Context, Result};
use quiche::h3::{self, Header};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    time::timeout,
};

use crate::{
    datagram::{parse_datagram, Datagram, Prefix},
    icmp, packet,
    tls::TlsMaterial,
    transport::{http2, status, Options, Session, Transport},
};

mod capsule;
mod device;
mod h2;
use device::{read_first, read_ready, Device, Native};

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod offline;
#[cfg(feature = "netstack")]
mod probe;
#[cfg(feature = "netstack")]
pub use probe::Probe;

pub struct Tunnel {
    backend: Backend,
    group: &'static str,
    handshake_time: Duration,
    link: IpLink,
    started: Instant,
    stats: Stats,
}

enum Backend {
    Http3(Box<Http3>),
    Http2(http2::Channel),
}

struct Http3 {
    session: Session,
    stream: u64,
    prefix: Prefix,
    established: bool,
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

/// Retain the first packet during connection setup. Never replay submitted data.
struct PendingPacket {
    frame: Datagram,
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
        let (backend, group, handshake_time) = match opts.transport {
            Transport::Http3 => {
                let h3 = Http3::open(tls, opts, link).await?;
                let group = h3.session.group;
                let time = h3.session.handshake_time;
                (Backend::Http3(Box::new(h3)), group, time)
            }
            Transport::Http2 => {
                let mut session = http2::Session::connect(tls, opts).await?;
                let channel = h2::connect(&mut session).await?;
                (
                    Backend::Http2(channel),
                    session.group,
                    session.handshake_time,
                )
            }
        };
        Ok(Self {
            backend,
            group,
            handshake_time,
            link,
            started,
            stats: Stats::default(),
        })
    }

    pub fn ip_limit(&self) -> Result<usize> {
        match &self.backend {
            Backend::Http3(h3) => h3.ip_limit(),
            Backend::Http2(_) => Ok(self.link.mtu),
        }
    }

    pub fn key_exchange(&self) -> &'static str {
        self.group
    }
    pub fn handshake_time(&self) -> Duration {
        self.handshake_time
    }
    pub fn path_mtu(&self) -> Option<usize> {
        match &self.backend {
            Backend::Http3(h3) => h3.session.wire.conn.pmtu(),
            Backend::Http2(_) => None,
        }
    }

    fn report(&self) {
        self.stats.report(self.started, &self.backend);
    }

    pub async fn close(&mut self) {
        match &mut self.backend {
            Backend::Http3(h3) => h3.session.wire.close().await,
            Backend::Http2(channel) => channel.driver.abort(),
        }
    }

    async fn forward(
        &mut self,
        dev: &mut impl Device,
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
        let mut h2 = h2::Transfer::default();
        loop {
            match &mut self.backend {
                Backend::Http2(channel) => {
                    if h2
                        .step(channel, dev, pending, self.link, &mut self.stats, &mut tick)
                        .await?
                        && !stats_period.is_zero()
                    {
                        self.report();
                    }
                }
                Backend::Http3(h3) => {
                    h3.control()?;
                    let cap = h3.ip_limit()?.min(mtu);
                    if cap < self.link.minimum {
                        bail!(
                            "path MTU fell below the minimum inner payload of {} bytes",
                            self.link.minimum
                        );
                    }
                    if let Some(frame) = pending.take() {
                        const BURST: usize = 16;
                        let since = frame.since;
                        h3.submit(dev.writer(), frame, cap, self.link, &mut self.stats)
                            .await?;
                        for _ in 1..BURST {
                            if h3.session.wire.conn.is_dgram_send_queue_full() {
                                break;
                            }
                            let Some(frame) = read_ready(dev).await? else {
                                break;
                            };
                            h3.submit(
                                dev.writer(),
                                PendingPacket { frame, since },
                                cap,
                                self.link,
                                &mut self.stats,
                            )
                            .await?;
                        }
                    }
                    // Flush before waiting: the very first DNS query may be the
                    // only packet this application ever submits.
                    h3.session.wire.flush()?;
                    h3.drain(dev.writer(), self.link, &mut self.stats).await?;
                    let can_read = !h3.session.wire.conn.is_dgram_send_queue_full();
                    tokio::select! {
                        r=h3.session.wire.wait()=>r?,
                        packet = read_first(dev), if can_read => *pending = Some(packet?),
                        _=tick.tick(),if !stats_period.is_zero()=>self.report(),
                    }
                }
            }
        }
    }
}

impl Http3 {
    async fn open(tls: &TlsMaterial, opts: &Options, link: IpLink) -> Result<Self> {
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
            established: false,
        };
        loop {
            tunnel.control()?;
            tunnel.session.wire.flush()?;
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
        link: IpLink,
        stats: &mut Stats,
    ) -> Result<()> {
        if !stats.prepare(dev, &mut packet.frame, link, cap).await? {
            return Ok(());
        }
        let len = packet.frame.as_ref().len();
        packet.frame.finish(&self.prefix, len);
        match self.session.wire.conn.dgram_send_buf(packet.frame) {
            Ok(()) => {
                stats.tx += 1;
                stats.tx_bytes += len as u64;
            }
            Err(quiche::Error::Done) => stats.congested += 1,
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    async fn drain(
        &mut self,
        dev: &mut (impl AsyncWrite + Unpin),
        link: IpLink,
        stats: &mut Stats,
    ) -> Result<()> {
        let conn = &mut self.session.wire.conn;
        loop {
            let frame = match conn.dgram_recv_buf() {
                Ok(frame) => frame,
                Err(quiche::Error::Done) => break,
                Err(e) => return Err(e.into()),
            };
            let Some(payload) = parse_datagram(frame.as_ref(), self.stream / 4) else {
                stats.invalid += 1;
                continue;
            };
            stats.inject(dev, payload, link).await?;
        }
        Ok(())
    }
}

impl Stats {
    async fn prepare(
        &mut self,
        dev: &mut (impl AsyncWrite + Unpin),
        frame: &mut Datagram,
        link: IpLink,
        cap: usize,
    ) -> Result<bool> {
        let payload = frame.payload_mut();
        let len = payload.len();
        if link.disabled(payload) {
            self.filtered += 1;
            return Ok(false);
        }
        if len > cap {
            if packet::validate_incoming(payload).is_err() {
                self.invalid += 1;
                return Ok(false);
            }
            self.too_big += 1;
            if let Some(error) = icmp::compose_icmp_too_large(payload, u16::try_from(cap)?) {
                write_packet(dev, &error).await?;
            }
            return Ok(false);
        }
        if packet::prepare_outgoing(payload).is_err() {
            self.invalid += 1;
            return Ok(false);
        }
        Ok(true)
    }

    async fn inject(
        &mut self,
        dev: &mut (impl AsyncWrite + Unpin),
        payload: &[u8],
        link: IpLink,
    ) -> Result<()> {
        if packet::validate_incoming(payload).is_err() {
            self.invalid += 1;
        } else if link.disabled(payload) {
            self.filtered += 1;
        } else {
            write_packet(dev, payload).await?;
            self.rx += 1;
            self.rx_bytes += payload.len() as u64;
        }
        Ok(())
    }

    fn report(&self, started: Instant, backend: &Backend) {
        let detail = match backend {
            Backend::Http2(_) => "transport=http2".to_owned(),
            Backend::Http3(h3) => {
                let conn = &h3.session.wire.conn;
                let q = conn.stats();
                format!(
                    "transport=http3 lost={} retrans={} udp_pmtu={:?}",
                    q.lost,
                    q.retrans,
                    conn.pmtu()
                )
            }
        };
        log::info!("tunnel uptime={}s tx={} tx_bytes={} rx={} rx_bytes={} invalid={} filtered={} too_big={} queue_drops={} {detail}",
            started.elapsed().as_secs(),self.tx,self.tx_bytes,self.rx,self.rx_bytes,self.invalid,self.filtered,self.too_big,self.congested);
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

pub use crate::hooks::Hooks;

pub async fn maintain(
    dev: &mut (impl AsyncRead + AsyncWrite + Unpin),
    tls: &TlsMaterial,
    opts: &Options,
    cfg: &TunnelOptions,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<()> {
    maintain_device(
        &mut Native::new(dev, cfg.link.mtu),
        tls,
        opts,
        cfg,
        shutdown,
    )
    .await
}

/// Forward packets directly from the virtual IP stack's transmit queue.
#[cfg(feature = "netstack")]
pub async fn maintain_userspace(
    dev: &mut crate::netstack::VirtualTun,
    tls: &TlsMaterial,
    opts: &Options,
    cfg: &TunnelOptions,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<()> {
    maintain_device(dev, tls, opts, cfg, shutdown).await
}

async fn maintain_device(
    dev: &mut impl Device,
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
                packet = read_first(dev) => Some(packet?),
            };
        }
        if pending
            .as_ref()
            .is_some_and(|p| cfg.link.disabled(p.frame.as_ref()))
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
                    hooks.run(true, opts.endpoint, None).await;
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
                    hooks.run(false, opts.endpoint, None).await;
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
        let mut device = Native::new(&mut device, 1280);
        let mut first = Some(read_first(&mut device).await?);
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
    let mut dev = Native::new(&mut dev, 1280);
    let mut first = Some(read_first(&mut dev).await?);
    let sent_count = |tun: &Tunnel| {
        let Backend::Http3(h3) = &tun.backend else {
            unreachable!()
        };
        h3.session.wire.conn.stats().sent
    };
    let before = sent_count(&tun);
    tokio::select! {
        r=tun.forward(&mut dev,&mut first,Duration::ZERO)=>panic!("early disconnect {r:?}"),
        r=timeout(Duration::from_secs(2),async{
            for i in 0..16 {assert_eq!(rx.recv().await, Some(i));}
        })=>r?,
    }
    let sent = sent_count(&tun) - before;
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
