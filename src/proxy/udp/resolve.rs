//! Per-association DNS work. Keep a single FIFO of packets for each
//! destination, including names waiting for a resolver slot.
use super::{Dialer, Stack};
use crate::netstack::UDP_BURST;
use std::{
    collections::{hash_map::Entry, HashMap, VecDeque},
    io,
    net::SocketAddr,
};
use tokio::{
    task::JoinSet,
    time::{timeout_at, Instant},
};

const PARALLEL: usize = 4;
type Key = (String, u16);
type Packets = Vec<Vec<u8>>;
type Addresses = io::Result<Vec<SocketAddr>>;

#[derive(Default)]
pub(super) struct Lookups {
    queued: VecDeque<(Key, Instant)>,
    running: JoinSet<(Key, Addresses)>,
    groups: HashMap<Key, Packets>,
    len: usize,
}

impl Lookups {
    pub(super) fn push(
        &mut self,
        dialer: &Dialer,
        stack: &Stack,
        host: &str,
        port: u16,
        payload: &[u8],
    ) {
        if self.len == UDP_BURST {
            stack.count(|s| s.udp_pending_full += 1);
            return;
        }
        self.len += 1;
        match self.groups.entry((host.to_ascii_lowercase(), port)) {
            Entry::Occupied(mut e) => {
                e.get_mut().push(payload.to_vec());
                stack.count(|s| s.udp_coalesced += 1);
            }
            Entry::Vacant(e) => {
                if self.running.len() == PARALLEL {
                    stack.count(|s| s.udp_dns_queued += 1);
                }
                self.queued
                    .push_back((e.key().clone(), Instant::now() + dialer.cfg.dns_timeout));
                e.insert(vec![payload.to_vec()]);
                self.start(dialer);
            }
        }
    }

    fn start(&mut self, dialer: &Dialer) {
        while self.running.len() < PARALLEL {
            let Some((key, deadline)) = self.queued.pop_front() else {
                break;
            };
            let dialer = dialer.clone();
            self.running.spawn(async move {
                // Queueing does not buy another DNS timeout.
                let result = if Instant::now() >= deadline {
                    Err(io::ErrorKind::TimedOut.into())
                } else {
                    timeout_at(deadline, dialer.resolve(&key.0, key.1))
                        .await
                        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
                };
                (key, result)
            });
        }
    }

    pub(super) async fn next(&mut self, dialer: &Dialer) -> io::Result<(Addresses, Packets)> {
        let Some(result) = self.running.join_next().await else {
            return std::future::pending().await;
        };
        let (key, addresses) = result.map_err(io::Error::other)?;
        let packets = self.groups.remove(&key).expect("in-flight DNS group");
        self.len -= packets.len();
        self.start(dialer);
        Ok((addresses, packets))
    }
}

#[tokio::test]
async fn cap_includes_waiting_and_coalesced_packets_and_releases_slots() -> anyhow::Result<()> {
    let (stack, _dev) = Stack::new(Some([192, 0, 2, 10].into()), None, 1280)?;
    let dialer = Dialer {
        client: stack.clone().into(),
        events: None,
        cfg: Default::default(),
    };
    let mut q = Lookups::default();
    // These literal targets exercise the queue without a network resolver.
    for port in 1..=8 {
        q.push(&dialer, &stack, "192.0.2.11", port, &[port as u8]);
    }
    for i in 8..=UDP_BURST {
        q.push(&dialer, &stack, "192.0.2.11", 8, &[i as u8]);
    }
    assert_eq!(q.running.len(), PARALLEL);
    assert_eq!(q.queued.len(), 8 - PARALLEL);
    assert_eq!(q.len, UDP_BURST);
    let counts = stack.counters();
    assert_eq!(counts.udp_pending_full, 1);
    assert_eq!(counts.udp_coalesced, (UDP_BURST - 8) as u64);
    assert_eq!(counts.udp_dns_queued, (8 - PARALLEL) as u64);
    for _ in 0..8 {
        let (addresses, packets) = q.next(&dialer).await?;
        let port = addresses?[0].port();
        assert_eq!(packets[0], &[port as u8]);
        if port == 8 {
            assert_eq!(packets.len(), UDP_BURST - 7);
            assert_eq!(packets.last().unwrap(), &[(UDP_BURST - 1) as u8]);
        }
    }
    assert_eq!(q.len, 0);
    q.push(&dialer, &stack, "Bad?", 1, &[1]);
    q.push(&dialer, &stack, "bad?", 1, &[2]);
    let (addresses, packets) = q.next(&dialer).await?;
    assert!(addresses.is_err());
    assert_eq!(packets, [vec![1], vec![2]]);
    assert!(q.groups.is_empty() && q.queued.is_empty() && q.running.is_empty());
    Ok(())
}
