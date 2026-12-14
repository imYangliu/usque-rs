use super::{Duration, Instant, Stack, State};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use std::{
    collections::VecDeque,
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{sleep, Sleep},
};

const QUEUE_LIMIT: usize = 64;

#[derive(Default)]
pub(super) struct Queue {
    packets: VecDeque<Vec<u8>>,
    pub(super) dropped: u64,
}

impl Queue {
    pub(super) fn len(&self) -> usize {
        self.packets.len()
    }
}

pub struct VirtualTun {
    stack: Stack,
    timer: Pin<Box<Sleep>>,
}

pub(super) struct Link<'a> {
    mtu: usize,
    outbound: &'a mut Queue,
    inbound: Option<&'a [u8]>,
}

impl<'a> Link<'a> {
    pub(super) fn new(mtu: usize, outbound: &'a mut Queue, inbound: Option<&'a [u8]>) -> Self {
        Self {
            mtu,
            outbound,
            inbound,
        }
    }
}

pub(super) struct Receive<'a>(&'a [u8]);
pub(super) struct Send<'a>(&'a mut Queue);
impl RxToken for Receive<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}
impl TxToken for Send<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut data = vec![0; len];
        let result = f(&mut data);
        if self.0.len() < QUEUE_LIMIT {
            self.0.packets.push_back(data);
        } else {
            self.0.dropped += 1;
        }
        result
    }
}
impl Device for Link<'_> {
    type RxToken<'a>
        = Receive<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = Send<'a>
    where
        Self: 'a;
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
    fn receive(&mut self, _: Instant) -> Option<(Receive<'_>, Send<'_>)> {
        Some((Receive(self.inbound.take()?), Send(self.outbound)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Send<'_>> {
        (self.outbound.len() < QUEUE_LIMIT).then_some(Send(self.outbound))
    }
}

impl State {
    pub(super) fn egress(&mut self) {
        let now = self.now();
        let mut link = Link::new(self.mtu, &mut self.outbound, None);
        self.iface.poll_egress(now, &mut link, &mut self.sockets);
    }
}

impl VirtualTun {
    pub(super) fn new(stack: Stack) -> Self {
        Self {
            stack,
            timer: Box::pin(sleep(Duration::ZERO)),
        }
    }
}

impl AsyncRead for VirtualTun {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let mut guard = this.stack.state();
        let state = &mut *guard;
        if state.outbound.packets.is_empty() {
            state.reader = Some(cx.waker().clone());
            state.reap();
            state.egress();
            if state.outbound.packets.is_empty() {
                let delay = state.iface.poll_delay(state.now(), &state.sockets);
                let cleanup =
                    (!state.closing.is_empty()).then(|| smoltcp::time::Duration::from_secs(1));
                if let Some(delay) = delay.into_iter().chain(cleanup).min() {
                    let next =
                        Duration::from_micros(delay.total_micros()).max(Duration::from_millis(1));
                    this.timer
                        .as_mut()
                        .reset(tokio::time::Instant::now() + next);
                    if this.timer.as_mut().poll(cx).is_ready() {
                        cx.waker().wake_by_ref();
                    }
                }
                return Poll::Pending;
            }
        }
        let packet = state.outbound.packets.pop_front().unwrap();
        if packet.len() > buf.remaining() {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        buf.put_slice(&packet);
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for VirtualTun {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut guard = self.stack.state();
        let state = &mut *guard;
        let now = state.now();
        let mut link = Link::new(state.mtu, &mut state.outbound, Some(buf));
        state
            .iface
            .poll_ingress_single(now, &mut link, &mut state.sockets);
        state.wake();
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn queue_counts_only_forced_replies_when_full() -> anyhow::Result<()> {
    let (stack, _dev) = Stack::new(Some([192, 0, 2, 10].into()), None, 1280)?;
    {
        let mut state = stack.state();
        let mut link = Link::new(1280, &mut state.outbound, Some(&[0; 32]));
        let now = Instant::from_millis(0);
        for _ in 0..QUEUE_LIMIT {
            link.transmit(now).unwrap().consume(40, |buf| buf.fill(1));
        }
        // Ordinary egress receives backpressure. Only receive() must
        // supply a TxToken when the queue is already full.
        assert!(link.transmit(now).is_none());
        link.receive(now).unwrap().1.consume(40, |buf| buf.fill(2));
        assert_eq!(state.outbound.len(), QUEUE_LIMIT);
    }
    assert_eq!(stack.counters().device_queue_full, 1);
    Ok(())
}
