//! Run optional L4 hooks in order. Reserve the disconnect slot before
//! publishing connect. A slow executable cannot stall the QUIC driver.
use crate::hooks::Hooks;
use std::net::SocketAddr;
use tokio::sync::mpsc;
use tokio_util::task::AbortOnDropHandle;

type Event = (bool, SocketAddr);
pub(super) type Queue = mpsc::Sender<Event>;

pub(super) fn start(
    hooks: Hooks,
    endpoint: SocketAddr,
    limit: usize,
) -> (Queue, AbortOnDropHandle<()>) {
    let (tx, mut rx) = mpsc::channel(limit.saturating_mul(2).clamp(32, 131072));
    let task = tokio::spawn(async move {
        while let Some((connected, target)) = rx.recv().await {
            hooks.run(connected, endpoint, Some(target)).await;
        }
    });
    (tx, AbortOnDropHandle::new(task))
}

pub(super) struct Disconnect {
    slot: Option<mpsc::OwnedPermit<Event>>,
    target: SocketAddr,
}
impl Drop for Disconnect {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            slot.send((false, self.target));
        }
    }
}

pub(super) fn connect(queue: &Queue, target: SocketAddr) -> Option<Disconnect> {
    if let Ok(slot) = queue.clone().try_reserve_owned() {
        if queue.try_send((true, target)).is_ok() {
            return Some(Disconnect {
                slot: Some(slot),
                target,
            });
        }
    }
    log::warn!("L4 hook queue full, skipping this pair of events");
    None
}
