//! RFC 1928 UDP ASSOCIATE. One client-facing socket per authenticated TCP
//! connection. All target sockets live exclusively in the virtual IP stack.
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
    task::JoinSet,
    time::{sleep_until, timeout, Instant},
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

fn header(prefix: [u8; 3], addr: SocketAddr) -> Vec<u8> {
    let mut result = Vec::with_capacity(22);
    result.extend_from_slice(&prefix);
    match addr.ip() {
        IpAddr::V4(v4) => {
            result.push(1);
            result.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            result.push(4);
            result.extend_from_slice(&v6.octets());
        }
    }
    result.extend_from_slice(&addr.port().to_be_bytes());
    result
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
            self.socket = Some(stack.udp(0)?);
        }
        let socket = self.socket.as_ref().unwrap();
        timeout(Duration::from_secs(1), socket.send_to(payload, addr)).await??;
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
    let mut client = (port != 0).then_some(SocketAddr::new(peer, port));
    control
        .write_all(&header([5, 0, 0], local.local_addr()?))
        .await?;
    let mut upstream = Association::default();
    // The longest SOCKS header is 262 bytes. Keep a spare byte so a
    // truncated datagram can never masquerade as a valid MTU-sized packet.
    let mtu = stack.mtu();
    let mut input = vec![0; mtu + 263];
    let mut output = vec![0; mtu];
    let mut eof = [0; 1];
    let mut lookups = JoinSet::new();
    loop {
        tokio::select! {
            _=control.read(&mut eof)=>return Ok(()),
            ()=upstream.expire(dialer.cfg.udp_timeout)=>upstream=Association::default(),
            packet=local.recv_from(&mut input)=>{
                let (n,from)=packet?;
                if n>=input.len() || from.ip()!=peer || client.is_some_and(|seen|seen!=from){continue;}
                let Some((target,payload))=parse(&input[..n]) else{continue};
                client=Some(from);
                match target {
                    Target::Address(addr)=>{let _=upstream.send(stack,addr,payload).await;}
                    Target::Domain(host,port) if lookups.len()<4=>{
                        let host=host.to_owned();
                        let payload=payload.to_vec();
                        let dialer=dialer.clone();
                        lookups.spawn(async move {
                            let addresses=dialer.resolve(&host,port).await?;
                            io::Result::Ok((addresses,payload))
                        });
                    }
                    _=>{}
                }
            }
            resolved=lookups.join_next(), if !lookups.is_empty()=>{
                if let Some(Ok(Ok((addresses,payload))))=resolved{
                    for addr in addresses {
                        if upstream.send(stack,addr,&payload).await.is_ok(){break;}
                    }
                }
            }
            packet=upstream.receive(&mut output)=>{
                let (n,source)=packet?;
                let Some(dest)=client else{continue};
                if !upstream.peers.contains(&source){continue;}
                upstream.last_activity=Some(Instant::now());
                let mut response=header([0,0,0],source);
                response.extend_from_slice(&output[..n]);
                local.send_to(&response,dest).await?;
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
        let head = header([0, 0, 0], addr);
        for i in 0..head.len() {
            assert!(parse(&head[..i]).is_none());
        }
        assert_eq!(parse(&head), Some((Target::Address(addr), &[][..])));
    }
}
