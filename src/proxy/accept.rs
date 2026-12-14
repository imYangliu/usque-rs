//! Keep serving existing clients while the OS is short of descriptors.
//! The retry deadline survives cancellation when a client task completes.
use std::{io, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    time::{sleep_until, Instant},
};

const FIRST_RETRY: Duration = Duration::from_millis(25);
const MAX_RETRY: Duration = Duration::from_millis(500);

pub(super) struct Gate {
    resume: Option<Instant>,
    delay: Duration,
    next_log: Instant,
}

impl Gate {
    pub(super) fn new(clients: usize, udp: bool) -> Self {
        #[cfg(unix)]
        {
            use rustix::process::{getrlimit, Resource};
            // One TCP descriptor per client plus a UDP socket per association.
            // Leave headroom for the runtime, logs and the outer transport.
            let budget = (clients as u64)
                .saturating_mul(if udp { 2 } else { 1 })
                .saturating_add(16);
            if let Some(limit) = getrlimit(Resource::Nofile).current.filter(|&n| n < budget) {
                log::warn!("file descriptor soft limit {limit} may be too low for {clients} clients (estimated budget {budget}); consider reducing --max-connections");
            }
        }
        #[cfg(not(unix))]
        let _ = (clients, udp);
        Self {
            resume: None,
            delay: FIRST_RETRY,
            next_log: Instant::now(),
        }
    }

    fn pause(&mut self, error: &io::Error) {
        let now = Instant::now();
        if now >= self.next_log {
            log::warn!("listener will retry after a socket error: {error}");
            self.next_log = now + Duration::from_secs(5);
        }
        self.resume = Some(now + self.delay);
        self.delay = (self.delay * 2).min(MAX_RETRY);
    }

    pub(super) async fn accept(&mut self, listener: &TcpListener) -> io::Result<TcpStream> {
        loop {
            if let Some(at) = self.resume {
                sleep_until(at).await;
                self.resume = None;
            }
            match listener.accept().await {
                Ok((socket, _)) => {
                    if let Err(err) = socket.set_nodelay(true) {
                        // This option is per connection, so do not tear down the listener.
                        log::debug!("failed to set TCP_NODELAY on incoming client: {err}");
                        continue;
                    }
                    self.delay = FIRST_RETRY;
                    return Ok(socket);
                }
                Err(e) if fatal(&e) => return Err(e),
                Err(e) => self.pause(&e),
            }
        }
    }
}

fn fatal(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        use rustix::io::Errno;
        if matches!(
            Errno::from_io_error(err),
            Some(Errno::BADF | Errno::NOTSOCK)
        ) {
            return true;
        }
    }
    matches!(
        err.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_is_bounded_and_invalid_listeners_are_fatal() {
        let mut gate = Gate::new(10, false);
        let err = io::Error::from(io::ErrorKind::OutOfMemory);
        for _ in 0..20 {
            gate.pause(&err);
        }
        assert_eq!(gate.delay, MAX_RETRY);
        assert!(!fatal(&err));
        assert!(fatal(&io::ErrorKind::InvalidInput.into()));
        #[cfg(unix)]
        {
            assert!(!fatal(&rustix::io::Errno::MFILE.into()));
            assert!(!fatal(&rustix::io::Errno::NFILE.into()));
            assert!(fatal(&rustix::io::Errno::BADF.into()));
        }
    }
}
