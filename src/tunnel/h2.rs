use super::{capsule, http2, read_first, Device, IpLink, PendingPacket, Stats};
use anyhow::{bail, Context, Result};
use bytes::Bytes;
use std::{future::poll_fn, task::Poll, time::Duration};
use tokio::time::{sleep_until, Instant};

pub(super) async fn connect(session: &mut http2::Session) -> Result<http2::Channel> {
    let request = http::Request::connect("cloudflareaccess.com:443")
        .version(http::Version::HTTP_2)
        .header("cf-connect-proto", "cf-connect-ip")
        .header("pq-enabled", "false")
        .header("user-agent", "")
        .body(())?;
    Ok(session.submit(request).await?.accept().await?)
}

enum Event {
    Writable(usize),
    Received(Option<Bytes>),
}

#[derive(Default)]
pub(super) struct Transfer {
    decoder: capsule::Decoder,
    outgoing: Bytes,
    packet_len: usize,
    deadline: Option<Instant>,
}

impl Transfer {
    pub async fn step(
        &mut self,
        channel: &mut http2::Channel,
        dev: &mut impl Device,
        pending: &mut Option<PendingPacket>,
        link: IpLink,
        stats: &mut Stats,
        tick: &mut tokio::time::Interval,
    ) -> Result<bool> {
        if let Some(mut packet) = pending.take() {
            if stats
                .prepare(dev.writer(), &mut packet.frame, link, link.mtu)
                .await?
            {
                let ip = packet.frame.as_ref();
                self.packet_len = ip.len();
                self.outgoing = capsule::encode(ip)?;
                self.deadline = Some(Instant::now() + Duration::from_secs(2));
            }
        }
        // A blocked send must keep reading the response and returning credit.
        let deadline = self.deadline;
        tokio::select! {
            packet = read_first(dev), if deadline.is_none() => *pending = Some(packet?),
            _ = tick.tick() => return Ok(true),
            () = async {sleep_until(deadline.unwrap()).await}, if deadline.is_some() => bail!("HTTP/2 write stalled"),
            event = poll_fn(|cx| {
                if deadline.is_some() {
                    if let Poll::Ready(n) = channel.poll_capacity(cx, self.outgoing.len()) {
                        return Poll::Ready(n.map(Event::Writable));
                    }
                }
                channel.poll_chunk(cx).map(|r| r.map(Event::Received))
            }) => match event? {
                Event::Writable(n) => {
                    channel.write(self.outgoing.split_to(n), false)?;
                    if self.outgoing.is_empty() {
                        stats.tx += 1;
                        stats.tx_bytes += self.packet_len as u64;
                        self.deadline = None;
                    }
                }
                Event::Received(chunk) => {
                    let chunk = chunk.context("HTTP/2 CONNECT-IP stream closed")?;
                    self.decoder.feed(&chunk);
                    while let Some(ip) = self.decoder.next_packet()? {
                        stats.inject(dev.writer(), &ip, link).await?;
                    }
                }
            },
        }
        Ok(false)
    }
}
