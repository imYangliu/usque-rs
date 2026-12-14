use super::Client;
use crate::test_peer::Peer;
use quiche::h3::NameValue;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

#[tokio::test]
async fn multiplexed_connect_keeps_working_after_target_refusal() -> anyhow::Result<()> {
    let mut peer = Peer::start(true, false).await?;
    let client = Client::new(peer.tls.clone(), peer.options.clone())?;
    timeout(Duration::from_secs(4), async {
        let mut a = client.connect("192.0.2.1:443".parse()?).await?;
        let err = client.connect("192.0.2.1:9".parse()?).await.err().unwrap();
        assert!(err.to_string().contains("403"), "{err}");
        let mut b = client.connect("[2001:db8::2]:8443".parse()?).await?;
        for expected in ["192.0.2.1:443", "192.0.2.1:9", "[2001:db8::2]:8443"] {
            let head = peer.requests.recv().await.unwrap();
            assert_eq!(head.len(), 2);
            assert_eq!(head[0].name(), b":method");
            assert_eq!(head[0].value(), b"CONNECT");
            assert_eq!(head[1].name(), b":authority");
            assert_eq!(head[1].value(), expected.as_bytes());
        }
        a.write_all(b"before").await?;
        b.write_all(b"second").await?;
        b.shutdown().await?;
        let mut data = Vec::new();
        b.read_to_end(&mut data).await?;
        assert_eq!(data, b"second");
        a.write_all(b" after").await?;
        a.shutdown().await?;
        data.clear();
        a.read_to_end(&mut data).await?;
        assert_eq!(data, b"before after");
        anyhow::Ok(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn slow_reader_cannot_stall_other_streams_or_drop_bytes() -> anyhow::Result<()> {
    let _ = env_logger::builder().is_test(true).try_init();
    let peer = Peer::start(true, false).await?;
    let client = Client::new(peer.tls.clone(), peer.options.clone())?;
    timeout(Duration::from_secs(6), async {
        let mut slow = client.connect("192.0.2.2:443".parse()?).await?;
        let pattern: Vec<_> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
        slow.write_all(&pattern).await?;
        slow.shutdown().await?;
        let mut fast = client.connect("192.0.2.3:443".parse()?).await?;
        fast.write_all(b"ping").await?;
        let mut buf = [0; 4];
        fast.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"ping");
        let mut got = Vec::new();
        slow.read_to_end(&mut got).await?;
        assert_eq!(got.len(), pattern.len());
        assert!(got == pattern);
        anyhow::Ok(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn goaway_rotates_new_dials_while_accepted_streams_drain() -> anyhow::Result<()> {
    let peer = Peer::start(true, false).await?;
    let client = Client::new(peer.tls.clone(), peer.options.clone())?;
    timeout(Duration::from_secs(5), async {
        let mut original = client.connect("192.0.2.1:4321".parse()?).await?;
        original.write_all(b"open").await?;
        let mut marker = [0; 4];
        original.read_exact(&mut marker).await?;
        assert_eq!(&marker, b"open");
        let mut second = client.connect("192.0.2.2:443".parse()?).await?;
        for (stream, bytes) in [(&mut original, b"done"), (&mut second, b"next")] {
            stream.write_all(bytes).await?;
            stream.shutdown().await?;
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await?;
            assert_eq!(reply, bytes);
        }
        assert_eq!(peer.requests.len(), 2);
        anyhow::Ok(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn shutdown_is_not_acknowledged_if_the_driver_loses_the_queued_fin() {
    let (mut stream, pump) = super::stream::pair(Default::default(), 0);
    stream.write_all(b"last").await.unwrap();
    let shutdown = tokio::spawn(async move { stream.shutdown().await });
    tokio::task::yield_now().await;
    drop(pump);
    assert!(shutdown.await.unwrap().is_err());
}

#[tokio::test]
async fn refused_and_abandoned_streams_are_reclaimed_on_a_live_session() -> anyhow::Result<()> {
    use super::{Request, Session, Worker};
    let peer = Peer::start(true, false).await?;
    let mut worker = Worker::new(Session::connect(&peer.tls, &peer.options, false).await?);
    timeout(Duration::from_secs(10), async {
        for i in 0..512 {
            let (reply, mut result) = tokio::sync::oneshot::channel();
            let addr = if i % 2 == 0 {
                "192.0.2.1:9"
            } else {
                "192.0.2.1:443"
            };
            let mut pending = Request {
                addr: addr.parse()?,
                reply,
            };
            while let Some(unsubmitted) = worker.submit(pending) {
                pending = unsubmitted;
                worker.session.wire.flush().await?;
                worker.wait().await?;
                worker.pump()?;
            }
            loop {
                worker.pump()?;
                if let Ok(response) = result.try_recv() {
                    assert_eq!(response.is_ok(), i % 2 == 1);
                    drop(response);
                    worker.pump()?;
                    break;
                }
                worker.session.wire.flush().await?;
                worker.wait().await?;
            }
            assert!(!worker.retiring);
            assert!(worker.streams.is_empty());
        }
        while !worker.resets.is_empty() {
            worker.session.wire.flush().await?;
            worker.wait().await?;
            worker.pump()?;
        }
        assert_eq!(peer.requests.len(), 512);
        anyhow::Ok(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn four_draining_sessions_leave_room_for_a_fresh_dial() -> anyhow::Result<()> {
    let peer = Peer::start(true, false).await?;
    let client = Client::new(peer.tls.clone(), peer.options.clone())?;
    timeout(Duration::from_secs(5), async {
        let mut held = Vec::new();
        for _ in 0..super::MAX_DRAINING {
            let mut stream = client.connect("192.0.2.1:4321".parse()?).await?;
            stream.write_all(b"a").await?;
            assert_eq!(stream.read_u8().await?, b'a');
            held.push(stream);
        }
        let next = timeout(
            Duration::from_secs(1),
            client.connect("192.0.2.1:443".parse()?),
        )
        .await??;
        held.push(next);
        for mut s in held {
            s.write_all(b"b").await?;
            assert_eq!(s.read_u8().await?, b'b');
        }
        anyhow::Ok(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn exhausted_drain_budget_fails_fast_and_recovers() -> anyhow::Result<()> {
    let peer = Peer::start(true, false).await?;
    let client = Client::new(peer.tls.clone(), peer.options.clone())?;
    timeout(Duration::from_secs(6), async {
        let mut held = Vec::new();
        for _ in 0..=super::MAX_DRAINING {
            let mut s = client.connect("192.0.2.1:4321".parse()?).await?;
            s.write_all(b"a").await?;
            assert_eq!(s.read_u8().await?, b'a');
            held.push(s);
        }
        let dest = "192.0.2.1:443".parse()?;
        let busy = timeout(Duration::from_millis(300), client.connect(dest)).await?;
        assert_eq!(busy.err().unwrap().kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!(
            peer.requests.len(),
            held.len(),
            "busy request must never reach the peer"
        );
        held.pop();
        loop {
            match client.connect(dest).await {
                Ok(mut stream) => {
                    stream.write_all(b"b").await?;
                    assert_eq!(stream.read_u8().await?, b'b');
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(Duration::from_millis(10)).await
                }
                Err(e) => return Err(e.into()),
            }
        }
        assert_eq!(peer.requests.len(), super::MAX_DRAINING + 2);
        anyhow::Ok(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn cancellation_wakes_a_session_without_incoming_data() -> anyhow::Result<()> {
    let mut peer = Peer::start(true, false).await?;
    let mut worker =
        super::Worker::new(super::Session::connect(&peer.tls, &peer.options, false).await?);
    let (reply, response) = tokio::sync::oneshot::channel();
    assert!(worker
        .submit(super::Request {
            addr: "192.0.2.201:443".parse()?,
            reply
        })
        .is_none());
    worker.session.wire.flush().await?;
    timeout(Duration::from_secs(2), peer.requests.recv())
        .await?
        .unwrap();
    drop(response);
    timeout(Duration::from_millis(500), async {
        while !worker.streams.is_empty() {
            worker.wait().await?;
            worker.pump()?;
        }
        anyhow::Ok(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn flow_control_wakes_partial_writes_with_idle_neighbors() -> anyhow::Result<()> {
    let peer = Peer::start(true, false).await?;
    let client = Client::new(peer.tls.clone(), peer.options.clone())?;
    timeout(Duration::from_secs(12), async {
        let target = "192.0.2.1:443".parse()?;
        let mut idle = Vec::new();
        for _ in 0..32 {
            idle.push(client.connect(target).await?);
        }
        let (mut read, mut write) = tokio::io::split(client.connect(target).await?);
        let data: Vec<_> = (0..1_200_000).map(|i| (i % 251) as u8).collect();
        let mut received = Vec::new();
        tokio::try_join!(
            async {
                write.write_all(&data).await?;
                write.shutdown().await
            },
            read.read_to_end(&mut received)
        )?;
        assert!(data == received);
        idle[8].write_all(b"x").await?;
        assert_eq!(idle[8].read_u8().await?, b'x');
        anyhow::Ok(())
    })
    .await??;
    Ok(())
}
