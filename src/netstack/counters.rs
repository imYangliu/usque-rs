//! Totals for this process's virtual interface. No client or target labels.
use super::Stack;

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub struct Counters {
    pub udp_sent: u64,
    pub udp_coalesced: u64,
    pub udp_dns_queued: u64,
    pub udp_dns_failed: u64,
    pub udp_pending_full: u64,
    pub udp_rejected_peer: u64,
    pub udp_invalid: u64,
    pub udp_too_large: u64,
    pub udp_send_timeout: u64,
    pub udp_send_failed: u64,
    pub device_queue_full: u64,
}

impl Stack {
    pub(crate) fn count(&self, record: impl FnOnce(&mut Counters)) {
        record(&mut self.state().counters);
    }

    pub fn counters(&self) -> Counters {
        let state = self.state();
        Counters {
            device_queue_full: state.outbound.dropped,
            ..state.counters
        }
    }

    pub fn report(&self) {
        let s = self.counters();
        log::info!(
            "netstack udp_sent={} udp_coalesced={} udp_dns_queued={} udp_dns_failed={} udp_pending_full={} udp_rejected_peer={} udp_invalid={} udp_too_large={} udp_send_timeout={} udp_send_failed={} device_queue_full={}",
            s.udp_sent, s.udp_coalesced, s.udp_dns_queued, s.udp_dns_failed, s.udp_pending_full, s.udp_rejected_peer,
            s.udp_invalid, s.udp_too_large, s.udp_send_timeout, s.udp_send_failed, s.device_queue_full
        );
    }
}
