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

pub struct VirtualTun {
    stack: Stack,
    timer: Pin<Box<Sleep>>,
}

pub(super) struct Link<'a> {
    mtu: usize,
    outbound: &'a mut VecDeque<Vec<u8>>,
    inbound: Option<&'a [u8]>,
}

impl<'a> Link<'a> {
    pub(super) fn new(
        mtu: usize,
        outbound: &'a mut VecDeque<Vec<u8>>,
        inbound: Option<&'a [u8]>,
    ) -> Self {
        Self {
            mtu,
            outbound,
            inbound,
        }
    }
}

pub(super) struct Receive<'a>(&'a [u8]);
pub(super) struct Send<'a>(&'a mut VecDeque<Vec<u8>>);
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
            self.0.push_back(data);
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
        if state.outbound.is_empty() {
            state.reader = Some(cx.waker().clone());
            state.reap();
            state.egress();
            if state.outbound.is_empty() {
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
        let packet = state.outbound.pop_front().unwrap();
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
