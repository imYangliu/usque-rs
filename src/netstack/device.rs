use super::{Duration, Instant, Stack, State};
use crate::datagram::Datagram;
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
    packets: VecDeque<Datagram>,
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
        let mut data = Datagram::for_tun(len);
        data.set_payload_len(len);
        // smoltcp may leave padding or reserved header bytes untouched.
        data.payload_mut().fill(0);
        let result = f(data.payload_mut());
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

    pub(crate) fn poll_frame(&mut self, cx: &mut Context<'_>) -> Poll<Datagram> {
        let mut guard = self.stack.state();
        let state = &mut *guard;
        if state.outbound.packets.is_empty() {
            state.reap();
            state.egress();
            if state.outbound.packets.is_empty() {
                state.reader = Some(cx.waker().clone());
                let delay = state.iface.poll_delay(state.now(), &state.sockets);
                let cleanup =
                    (!state.closing.is_empty()).then(|| smoltcp::time::Duration::from_secs(1));
                if let Some(delay) = delay.into_iter().chain(cleanup).min() {
                    let next =
                        Duration::from_micros(delay.total_micros()).max(Duration::from_millis(1));
                    self.timer
                        .as_mut()
                        .reset(tokio::time::Instant::now() + next);
                    if self.timer.as_mut().poll(cx).is_ready() {
                        cx.waker().wake_by_ref();
                    }
                }
                return Poll::Pending;
            }
        }
        Poll::Ready(state.outbound.packets.pop_front().unwrap())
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
        let frame = std::task::ready!(self.get_mut().poll_frame(cx));
        let packet = frame.as_ref();
        if packet.len() > buf.remaining() {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        buf.put_slice(packet);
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

#[tokio::test]
async fn tx_buffer_reaches_quic_without_a_payload_copy() -> anyhow::Result<()> {
    use crate::datagram::{parse_datagram, Prefix};
    let (stack, mut dev) = Stack::new(Some([192, 0, 2, 10].into()), None, 1280)?;
    let prefix = Prefix::new(16384)?;
    let mut recycled = None;
    for len in [1280, 32, 1160, 32] {
        let ptr = {
            let mut state = stack.state();
            let mut link = Link::new(1280, &mut state.outbound, None);
            let tx = link.transmit(Instant::from_millis(0)).unwrap();
            tx.consume(len, |data| {
                assert_eq!(data.len(), len);
                assert!(data.iter().all(|&x| x == 0));
                data.fill(0x5a);
                data.as_ptr() as usize
            })
        };
        if let Some(prev) = recycled {
            assert_eq!(prev, ptr);
        }
        let mut frame = std::future::poll_fn(|cx| dev.poll_frame(cx)).await;
        assert_eq!(frame.as_ref().as_ptr() as usize, ptr);
        assert_eq!(frame.as_ref().len(), len);
        frame.finish(&prefix, len);
        let packet = parse_datagram(frame.as_ref(), 16384).unwrap();
        assert_eq!(packet.as_ptr() as usize, ptr);
        assert_eq!(packet, vec![0x5a; len]);
        recycled = Some(ptr);
    }
    Ok(())
}
