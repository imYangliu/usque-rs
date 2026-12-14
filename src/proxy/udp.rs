//! RFC 1928 UDP ASSOCIATE. One client-facing socket per authenticated TCP
//! connection. All target sockets live exclusively in the virtual IP stack.
mod resolve;
use super::{Backend, Dialer};
use crate::netstack::{Stack, Udp};
use hickory_resolver::net::runtime::DnsUdpSocket;
use std::{
    collections::VecDeque,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::{sleep_until, timeout_at, Instant},
};

#[derive(Debug, PartialEq)]
enum Target<'a> {
    Address(SocketAddr),
    Domain(&'a str, u16),
}

fn take<const N: usize>(cursor: &mut &[u8]) -> Option<[u8; N]> {
    cursor.split_off(..N)?.try_into().ok()
}

fn parse(data: &[u8]) -> Option<(Target<'_>, &[u8])> {
    // No fragmentation support: RFC 1928 requires silently dropping FRAG != 0.
    if data.get(..3)? != [0, 0, 0] {
        return None;
    }
    let mut cursor = data.get(4..)?;
    let addr = match *data.get(3)? {
        1 => Some(IpAddr::V4(Ipv4Addr::from(take::<4>(&mut cursor)?))),
        4 => Some(IpAddr::V6(Ipv6Addr::from(take::<16>(&mut cursor)?))),
        3 => None,
        _ => return None,
    };
    let host = if addr.is_none() {
        let len = usize::from(*cursor.split_off_first()?);
        if len == 0 {
            return None;
        }
        std::str::from_utf8(cursor.split_off(..len)?).ok()?
    } else {
        ""
    };
    let port = u16::from_be_bytes(take::<2>(&mut cursor)?);
    if port == 0 {
        return None;
    }
    let target = match addr {
        Some(ip) => Target::Address(SocketAddr::new(ip, port)),
        None => Target::Domain(host, port),
    };
    Some((target, cursor))
}

const HEADROOM: usize = 22;
const SEND_TIMEOUT: Duration = Duration::from_secs(1);

/// Prepend the address in reserved space. Replies stay in the receive buffer.
fn header(buf: &mut [u8], prefix: [u8; 3], addr: SocketAddr) -> &[u8] {
    let (start, kind) = match addr.ip() {
        IpAddr::V4(v4) => {
            buf[16..20].copy_from_slice(&v4.octets());
            (12, 1)
        }
        IpAddr::V6(v6) => {
            buf[4..20].copy_from_slice(&v6.octets());
            (0, 4)
        }
    };
    buf[start..start + 3].copy_from_slice(&prefix);
    buf[start + 3] = kind;
    buf[20..22].copy_from_slice(&addr.port().to_be_bytes());
    &buf[start..]
}

#[derive(Default)]
struct Association {
    socket: Option<Udp>,
    peers: VecDeque<SocketAddr>,
    last_activity: Option<Instant>,
}

impl Association {
    async fn send(&mut self, stack: &Stack, addr: SocketAddr, payload: &[u8]) -> io::Result<()> {
        if self.socket.is_none() {
            self.socket = Some(stack.udp_relay()?);
        }
        let socket = self.socket.as_ref().unwrap();
        socket.send_to(payload, addr).await?;
        if let Some(pos) = self.peers.iter().position(|s| *s == addr) {
            self.peers.remove(pos);
        }
        if self.peers.len() >= 128 {
            self.peers.pop_front();
        }
        self.peers.push_back(addr);
        self.last_activity = Some(Instant::now());
        Ok(())
    }
    async fn dispatch(
        &mut self,
        stack: &Stack,
        addresses: &[SocketAddr],
        payload: &[u8],
        deadline: Instant,
    ) {
        let mtu = stack.mtu();
        let mut candidates = addresses
            .iter()
            .copied()
            .filter(|&addr| crate::netstack::udp_fits(mtu, addr, payload.len()))
            .peekable();
        if candidates.peek().is_none() {
            stack.count(|s| s.udp_too_large += 1);
            return;
        }
        // Only try another address if the first send was never accepted.
        // A whole resolved batch shares one timeout, even under backpressure.
        let send = async {
            for addr in candidates {
                if self.send(stack, addr, payload).await.is_ok() {
                    return true;
                }
            }
            false
        };
        if Instant::now() >= deadline {
            stack.count(|s| s.udp_send_timeout += 1);
            return;
        }
        let sent = timeout_at(deadline, send).await;
        stack.count(|s| match sent {
            Ok(true) => s.udp_sent += 1,
            Ok(false) => s.udp_send_failed += 1,
            Err(_) => s.udp_send_timeout += 1,
        });
    }

    async fn receive(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match &self.socket {
            Some(socket) => socket.recv_from(buf).await,
            None => std::future::pending().await,
        }
    }
    async fn expire(&self, duration: Duration) {
        match self.last_activity {
            Some(at) if !duration.is_zero() => sleep_until(at + duration).await,
            _ => std::future::pending().await,
        }
    }
}

pub(super) async fn relay(mut control: TcpStream, dialer: Dialer, port: u16) -> anyhow::Result<()> {
    let Backend::Tunnel(stack) = &dialer.client else {
        anyhow::bail!("UDP requires an IP tunnel");
    };
    let local = UdpSocket::bind(SocketAddr::new(control.local_addr()?.ip(), 0)).await?;
    let peer = control.peer_addr()?.ip();
    let client = (port != 0).then_some(SocketAddr::new(peer, port));
    control
        .write_all(header(&mut [0; HEADROOM], [5, 0, 0], local.local_addr()?))
        .await?;
    // Closing the TCP connection cancels blocked sends as well as DNS jobs.
    let mut eof = [0; 1];
    tokio::select! {
        biased;
        _ = control.read(&mut eof) => Ok(()),
        result = transfer(local, &dialer, stack, peer, client) => result,
    }
}

async fn transfer(
    local: UdpSocket,
    dialer: &Dialer,
    stack: &Stack,
    peer: IpAddr,
    mut client: Option<SocketAddr>,
) -> anyhow::Result<()> {
    let mut upstream = Association::default();
    // The longest SOCKS header is 262 bytes. Keep a spare byte so a
    // truncated datagram can never masquerade as a valid MTU-sized packet.
    let mtu = stack.mtu();
    let mut input = vec![0; mtu + 263];
    let mut output = vec![0; HEADROOM + mtu];
    let mut lookups = resolve::Lookups::default();
    loop {
        tokio::select! {
            () = upstream.expire(dialer.cfg.udp_timeout) => upstream = Association::default(),
            packet = local.recv_from(&mut input) => {
                let (n, from) = packet?;
                if from.ip() != peer || client.is_some_and(|seen| seen != from) {
                    stack.count(|s| s.udp_rejected_peer += 1);
                    continue;
                }
                let Some((target, payload)) = parse(&input[..n]) else {
                    stack.count(|s| s.udp_invalid += 1);
                    continue;
                };
                if payload.len() > mtu - 28 {
                    stack.count(|s| s.udp_too_large += 1);
                    continue;
                }
                client = Some(from);
                match target {
                    Target::Address(addr) => {
                        upstream.dispatch(stack, &[addr], payload, Instant::now() + SEND_TIMEOUT).await;
                    }
                    Target::Domain(host, port) => lookups.push(dialer, stack, host, port, payload),
                }
            }
            resolved = lookups.next(dialer) => {
                let (addresses, packets) = resolved?;
                match addresses {
                    Ok(addresses) if !addresses.is_empty() => {
                        let deadline = Instant::now() + SEND_TIMEOUT;
                        for payload in packets {
                            upstream.dispatch(stack, &addresses, &payload, deadline).await;
                        }
                    }
                    _ => stack.count(|s| s.udp_dns_failed += packets.len() as u64),
                }
            }
            packet = upstream.receive(&mut output[HEADROOM..]) => {
                let (n, source) = packet?;
                let Some(dest) = client else {continue};
                if !upstream.peers.contains(&source) {
                    stack.count(|s| s.udp_rejected_peer += 1);
                    continue;
                }
                upstream.last_activity = Some(Instant::now());
                let response = header(&mut output[..HEADROOM + n], [0, 0, 0], source);
                local.send_to(response, dest).await?;
            }
        }
    }
}

#[test]
fn datagram_header_bounds_and_fragmentation() {
    let mut frame = vec![0, 0, 0, 3, 3, b'a', b'.', b'b', 1, 187];
    for i in 0..frame.len() {
        assert!(parse(&frame[..i]).is_none());
    }
    frame.push(7);
    assert_eq!(parse(&frame), Some((Target::Domain("a.b", 443), &[7][..])));
    frame[2] = 1;
    assert!(parse(&frame).is_none());
    for ip in ["192.0.2.88:53", "[2001:db8::4]:53"] {
        let addr = ip.parse().unwrap();
        let mut buf = [0; HEADROOM];
        let head = header(&mut buf, [0, 0, 0], addr);
        for i in 0..head.len() {
            assert!(parse(&head[..i]).is_none());
        }
        assert_eq!(parse(head), Some((Target::Address(addr), &[][..])));
    }
}

#[tokio::test]
async fn outbound_limits_are_counted_without_duplicate_transmission() -> anyhow::Result<()> {
    let (stack, _dev) = Stack::new(Some([192, 0, 2, 10].into()), None, 1280)?;
    let mut assoc = Association::default();
    let v6 = "[2001:db8::1]:53".parse()?;
    let v4 = "192.0.2.11:53".parse()?;
    let deadline = Instant::now() + SEND_TIMEOUT;
    assoc.dispatch(&stack, &[v6], &[0; 1233], deadline).await;
    assoc
        .dispatch(&stack, &[v6], b"unsupported", deadline)
        .await;
    for _ in 0..16 {
        assoc.dispatch(&stack, &[v6, v4, v4], b"x", deadline).await;
    }
    // The TUN isn't draining. All 16 slots are occupied.
    assoc
        .dispatch(
            &stack,
            &[v4],
            b"x",
            Instant::now() + Duration::from_millis(10),
        )
        .await;
    assert_eq!(
        stack.counters(),
        crate::netstack::Counters {
            udp_sent: 16,
            udp_send_failed: 1,
            udp_too_large: 1,
            udp_send_timeout: 1,
            ..Default::default()
        }
    );
    Ok(())
}

#[tokio::test]
async fn closing_control_cancels_a_blocked_relay() -> anyhow::Result<()> {
    use tokio::{net::TcpListener, time::timeout};
    let (stack, _dev) = Stack::new(Some([192, 0, 2, 10].into()), None, 1280)?;
    let dialer = Dialer {
        client: stack.clone().into(),
        events: None,
        cfg: Default::default(),
    };
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let mut control = TcpStream::connect(tcp.local_addr()?).await?;
    let (other, _) = tcp.accept().await?;
    let task = tokio::spawn(relay(other, dialer, 0));
    let mut reply = [0; 10];
    control.read_exact(&mut reply).await?;
    let addr = SocketAddr::new(
        tcp.local_addr()?.ip(),
        u16::from_be_bytes([reply[8], reply[9]]),
    );
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    for i in 0..17 {
        udp.send_to(&[0, 0, 0, 1, 192, 0, 2, 11, 0, 53, i], addr)
            .await?;
    }
    timeout(Duration::from_secs(2), async {
        while stack.counters().udp_sent < 16 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    drop(control);
    timeout(Duration::from_millis(300), task).await???;
    assert_eq!(stack.counters().udp_send_timeout, 0);
    // The original client-facing socket was actually released.
    let _rebound = UdpSocket::bind(addr).await?;
    Ok(())
}
