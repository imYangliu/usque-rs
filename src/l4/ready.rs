//! Bridge application wakeups to a single QUIC owner. There can be only a
//! bounded number of outstanding notifications per stream: the read/write
//! channels provide backpressure and each cancellation fires once.
use std::{
    sync::{Arc, Mutex},
    task::{Context, Wake, Waker},
};
use tokio::sync::Notify;

#[derive(Default)]
pub(super) struct Ready {
    ids: Mutex<Vec<u64>>,
    notify: Notify,
}

impl Ready {
    pub fn mark(&self, id: u64) {
        let first = {
            let mut ids = self.ids.lock().unwrap();
            ids.push(id);
            ids.len() == 1
        };
        if first {
            self.notify.notify_one();
        }
    }

    pub fn collect(&self, dst: &mut Vec<u64>) {
        dst.append(&mut self.ids.lock().unwrap());
        dst.sort_unstable();
        dst.dedup();
    }

    pub async fn notified(&self) {
        self.notify.notified().await;
    }

    // Install one per-stream waker at submission. An abandoned handshake
    // must be reaped even if no further QUIC packet ever arrives.
    pub fn watch(self: &Arc<Self>, id: u64, reply: &mut super::Reply) {
        let waker = Waker::from(Arc::new(Closed {
            ready: self.clone(),
            id,
        }));
        if reply
            .poll_closed(&mut Context::from_waker(&waker))
            .is_ready()
        {
            self.mark(id);
        }
    }
}

struct Closed {
    ready: Arc<Ready>,
    id: u64,
}

impl Wake for Closed {
    fn wake(self: Arc<Self>) {
        self.ready.mark(self.id);
    }
}
