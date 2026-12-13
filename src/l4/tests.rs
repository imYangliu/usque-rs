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
    let (mut stream, pump) = super::stream::pair(Default::default());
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
