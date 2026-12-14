//! In-process IP device. Socket operations and the CONNECT-IP driver share
//! a synchronous lock only for short smoltcp calls, never over an await.
//! The TUN reader drives egress and retransmission timers on demand.
mod counters;
pub use counters::Counters;
mod device;
mod resolver;
pub use resolver::TunnelRuntime;
mod tcp;
pub use tcp::Tcp;
#[cfg(test)]
mod tests;
mod udp;

use crate::config::unicast;
use anyhow::{ensure, Result};
pub use device::VirtualTun;
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    time::Instant,
    wire::{HardwareAddress, IpAddress, IpCidr},
};
use std::{
    collections::{HashSet, VecDeque},
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard},
    task::Waker,
    time::Duration,
};
pub use udp::Udp;
pub(crate) use udp::{fits as udp_fits, UDP_BURST};

/// Fixed per-socket buffering. The default preserves the existing TCP windows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum TcpBuffers {
    /// 128 KiB receive, 64 KiB send.
    #[default]
    Standard,
    /// 32 KiB receive, 16 KiB send. May limit throughput on long paths.
    Compact,
}

#[derive(Clone)]
pub struct Stack(Arc<Mutex<State>>);

#[derive(Default)]
struct Ports(HashSet<u16>);

struct State {
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp_buffers: TcpBuffers,
    tcp_ports: Ports,
    udp_ports: Ports,
    outbound: device::Queue,
    counters: Counters,
    closing: VecDeque<tcp::Closing>,
    reader: Option<Waker>,
    mtu: usize,
    v4: bool,
    v6: bool,
    origin: std::time::Instant,
}

impl Stack {
    pub fn new(
        v4: Option<Ipv4Addr>,
        v6: Option<Ipv6Addr>,
        mtu: usize,
    ) -> Result<(Stack, VirtualTun)> {
        Self::with_tcp_buffers(v4, v6, mtu, TcpBuffers::default())
    }

    pub fn with_tcp_buffers(
        v4: Option<Ipv4Addr>,
        v6: Option<Ipv6Addr>,
        mtu: usize,
        tcp_buffers: TcpBuffers,
    ) -> Result<(Stack, VirtualTun)> {
        crate::tunnel::IpLink::userspace(mtu, v4.is_some(), v6.is_some())?;
        ensure!(
            v4.is_none_or(|a| unicast(a.into())) && v6.is_none_or(|a| unicast(a.into())),
            "invalid tunnel address"
        );
        let mut seed = [0u8; 8];
        boring::rand::rand_bytes(&mut seed)?;
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = u64::from_be_bytes(seed);
        let mut iface = Interface::new(
            cfg,
            &mut device::Link::new(mtu, &mut device::Queue::default(), None),
            Instant::from_millis(0),
        );
        iface.update_ip_addrs(|addresses| {
            if let Some(addr) = v4 {
                addresses
                    .push(IpCidr::new(IpAddress::Ipv4(addr), 32))
                    .expect("room for IPv4");
            }
            if let Some(addr) = v6 {
                addresses
                    .push(IpCidr::new(IpAddress::Ipv6(addr), 128))
                    .expect("room for IPv6");
            }
        });
        if let Some(ip) = v4 {
            iface
                .routes_mut()
                .add_default_ipv4_route(ip)
                .map_err(|_| io::Error::other("route table full"))?;
        }
        if let Some(ip) = v6 {
            iface
                .routes_mut()
                .add_default_ipv6_route(ip)
                .map_err(|_| io::Error::other("route table full"))?;
        }
        let stack = Self(Arc::new(Mutex::new(State {
            iface,
            sockets: SocketSet::new(Vec::new()),
            tcp_buffers,
            tcp_ports: Ports::default(),
            udp_ports: Ports::default(),
            outbound: device::Queue::default(),
            counters: Counters::default(),
            closing: Default::default(),
            reader: None,
            mtu,
            v4: v4.is_some(),
            v6: v6.is_some(),
            origin: std::time::Instant::now(),
        })));
        Ok((stack.clone(), VirtualTun::new(stack)))
    }
    pub(crate) fn supports(&self, endpoint: SocketAddr) -> bool {
        self.state().check(endpoint).is_ok()
    }
    pub(crate) fn mtu(&self) -> usize {
        self.state().mtu
    }
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("network state lock poisoned")
    }
}

impl State {
    fn now(&self) -> Instant {
        Instant::from_micros(self.origin.elapsed().as_micros() as i64)
    }
    fn wake(&mut self) {
        // A single device drains this queue. More packets before its next
        // Pending poll do not require additional executor notifications.
        if let Some(reader) = self.reader.take() {
            reader.wake();
        }
    }
    fn check(&self, endpoint: SocketAddr) -> io::Result<()> {
        if endpoint.port() == 0 || !unicast(endpoint.ip()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if (endpoint.is_ipv4() && !self.v4) || (endpoint.is_ipv6() && !self.v6) {
            return Err(io::ErrorKind::NetworkUnreachable.into());
        }
        Ok(())
    }
}
impl Ports {
    fn reserve(&mut self, port: u16) -> io::Result<u16> {
        if port != 0 {
            if self.0.insert(port) {
                return Ok(port);
            }
            return Err(io::ErrorKind::AddrInUse.into());
        }
        let mut random = [0; 2];
        boring::rand::rand_bytes(&mut random).map_err(io::Error::other)?;
        let start = u16::from_ne_bytes(random);
        for delta in 0..16384u16 {
            let ephemeral = 0xc000 | start.wrapping_add(delta);
            if self.0.insert(ephemeral) {
                return Ok(ephemeral);
            }
        }
        Err(io::ErrorKind::AddrNotAvailable.into())
    }
    fn release(&mut self, port: u16) {
        self.0.remove(&port);
    }
}
