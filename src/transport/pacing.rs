//! At most one encrypted packet waits for release. The timer is independent
//! of QUIC loss detection and must survive cancellation by a read or a TUN event.
use std::time::Instant;

#[derive(Clone, Copy, Debug)]
pub(super) struct Pending {
    pub len: usize,
    pub at: Instant,
    pub blocked_until: Option<Instant>,
}

#[derive(Default)]
pub(super) struct Timer {
    #[cfg(target_os = "linux")]
    high_res: Option<linux::TimerFd>,
    #[cfg(target_os = "linux")]
    fallback: bool,
}

impl Timer {
    pub async fn wait(&mut self, at: Instant) {
        if at <= Instant::now() {
            return;
        }
        #[cfg(target_os = "linux")]
        if !self.fallback {
            // Only allocate a descriptor if quiche actually requests a delay.
            match linux::wait(&mut self.high_res, at).await {
                Ok(()) => return,
                Err(e) => {
                    log::debug!("QUIC pacing timer unavailable, using Tokio: {e}");
                    self.fallback = true;
                    self.high_res = None;
                }
            }
        }
        tokio::time::sleep_until(at.into()).await;
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use rustix::{
        fd::OwnedFd,
        time::{
            timerfd_create, timerfd_settime, Itimerspec, TimerfdClockId, TimerfdFlags,
            TimerfdTimerFlags,
        },
    };
    use std::{io, time::Instant};
    use tokio::io::{unix::AsyncFd, Interest};

    pub(super) struct TimerFd {
        fd: AsyncFd<OwnedFd>,
        armed: Option<Instant>,
    }

    // Tokio's millisecond clock is coarse for the gaps between QUIC packets.
    // Use a monotonic one-shot timer without blocking the connection task.
    pub(super) async fn wait(timer: &mut Option<TimerFd>, at: Instant) -> io::Result<()> {
        let timer = match timer {
            Some(timer) => timer,
            None => {
                let fd = timerfd_create(
                    TimerfdClockId::Monotonic,
                    TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
                )?;
                timer.insert(TimerFd {
                    fd: AsyncFd::with_interest(fd, Interest::READABLE)?,
                    armed: None,
                })
            }
        };
        loop {
            let delay = at.saturating_duration_since(Instant::now());
            if delay.is_zero() {
                return Ok(());
            }
            if timer.armed != Some(at) {
                let spec = Itimerspec {
                    it_interval: Default::default(),
                    it_value: delay.try_into().map_err(io::Error::other)?,
                };
                timerfd_settime(timer.fd.get_ref(), TimerfdTimerFlags::empty(), &spec)?;
                timer.armed = Some(at);
            }
            let mut ready = timer.fd.readable().await?;
            match ready
                .try_io(|fd| rustix::io::read(fd.get_ref(), &mut [0u8; 8]).map_err(io::Error::from))
            {
                Ok(result) => {
                    result?;
                    ready.clear_ready();
                    timer.armed = None;
                }
                Err(_stale) => continue,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    #[tokio::test]
    async fn cancelling_a_timer_does_not_corrupt_the_next_deadline() {
        let mut timer = Timer::default();
        tokio::select! {
            () = timer.wait(Instant::now() + Duration::from_secs(3)) => panic!("released early"),
            () = sleep(Duration::from_millis(2)) => {}
        }
        for _ in 0..3 {
            let next = Instant::now() + Duration::from_millis(3);
            timeout(Duration::from_millis(200), timer.wait(next))
                .await
                .unwrap();
            assert!(Instant::now() >= next);
        }
    }
}
