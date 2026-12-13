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
