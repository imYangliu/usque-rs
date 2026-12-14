use super::*;
use hickory_resolver::net::runtime::DnsUdpSocket;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

fn pair(last: u8) -> anyhow::Result<(Stack, VirtualTun)> {
    Stack::new(
        Some([192, 0, 2, last].into()),
        Some(format!("2001:db8::{last}").parse()?),
        1280,
    )
}

async fn bridge(mut a: VirtualTun, mut b: VirtualTun) -> io::Result<()> {
    let mut ab = [0; 1280];
    let mut ba = [0; 1280];
    loop {
        tokio::select! {
            n=a.read(&mut ab)=>{b.write_all(&ab[..n?]).await?;}
            n=b.read(&mut ba)=>{a.write_all(&ba[..n?]).await?;}
        }
    }
}

#[tokio::test]
async fn udp_crosses_both_families_and_releases_ports() -> anyhow::Result<()> {
    let (a, left) = pair(10)?;
    let (b, right) = pair(11)?;
    let task = tokio::spawn(bridge(left, right));
    for (dst, src) in [
        ("192.0.2.11:53", "192.0.2.10:53000"),
        ("[2001:db8::11]:53", "[2001:db8::10]:53000"),
    ] {
        let client = a.udp(53000)?;
        let server = b.udp(53)?;
        assert!(a.udp(53000).is_err());
        client.send_to(b"payload", dst.parse()?).await?;
        let mut data = [0; 100];
        let (len, peer) = timeout(Duration::from_secs(2), server.recv_from(&mut data)).await??;
        assert_eq!(peer, src.parse()?);
        assert_eq!(&data[..len], b"payload");
        assert!(client.send_to(&[0; 1280], dst.parse()?).await.is_err());
        server.send_to(b"reply", peer).await?;
        let (len, peer) = timeout(Duration::from_secs(2), client.recv_from(&mut data)).await??;
        assert_eq!(&data[..len], b"reply");
        assert_eq!(peer, dst.parse()?);
    }
    task.abort();
    Ok(())
}

#[tokio::test]
async fn tcp_connect_and_half_close_preserve_data_and_reject_closed_ports() -> anyhow::Result<()> {
    for buffers in [TcpBuffers::Standard, TcpBuffers::Compact] {
        check_tcp_transfer(buffers).await?;
    }
    Ok(())
}

async fn check_tcp_transfer(buffers: TcpBuffers) -> anyhow::Result<()> {
    let (a, left) = Stack::with_tcp_buffers(
        Some([192, 0, 2, 10].into()),
        Some("2001:db8::10".parse()?),
        1280,
        buffers,
    )?;
    let (b, right) = pair(11)?;
    let task = tokio::spawn(bridge(left, right));
    timeout(Duration::from_secs(3), async {
        let mut server = b.listen(8888)?;
        let mut client = a.connect("[2001:db8::11]:8888".parse()?).await?;
        server.established().await?;
        let data: Vec<_> = (0..300_000).map(|i| (i % 251) as u8).collect();
        let (written, read) = tokio::join!(
            async {
                client.write_all(&data).await?;
                client.shutdown().await
            },
            async {
                let mut buf = Vec::new();
                server.read_to_end(&mut buf).await?;
                io::Result::Ok(buf)
            }
        );
        written?;
        let received = read?;
        assert_eq!(received.len(), data.len());
        assert!(received == data);
        server.write_all(b"last bytes").await?;
        server.shutdown().await?;
        drop(server);
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await?;
        assert_eq!(reply, b"last bytes");
        let error = a.connect("192.0.2.11:9999".parse()?).await.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        anyhow::Ok(())
    })
    .await??;
    task.abort();
    Ok(())
}

#[tokio::test]
async fn tunnel_dns_receives_queries_without_host_connectivity() -> anyhow::Result<()> {
    let (a, left) = pair(10)?;
    let (b, right) = pair(11)?;
    let task = tokio::spawn(bridge(left, right));
    let server = b.udp(53)?;
    let dns = crate::proxy::Dns::tunnel(a, &["192.0.2.11:53".parse()?], Duration::from_secs(2))?;
    let responder = tokio::spawn(async move {
        let mut query = [0; 1500];
        for _ in 0..2 {
            let (n, addr) = server.recv_from(&mut query).await?;
            assert_eq!(addr.ip(), std::net::IpAddr::from([192, 0, 2, 10]));
            let reply = crate::test_peer::dns_reply(&query[..n], &["192.0.2.22".parse()?], false);
            server.send_to(&reply, addr).await?;
        }
        anyhow::Ok(())
    });
    let ips = timeout(Duration::from_secs(3), dns.lookup("example.org.", 443)).await??;
    assert_eq!(ips, ["192.0.2.22:443".parse()?]);
    timeout(Duration::from_secs(1), responder).await???;
    task.abort();
    Ok(())
}

#[tokio::test]
async fn truncated_dns_retries_tcp_inside_the_same_tunnel() -> anyhow::Result<()> {
    let (a, left) = pair(10)?;
    let (b, right) = pair(11)?;
    let bridge = tokio::spawn(bridge(left, right));
    let udp = b.udp(53)?;
    let mut tcp = b.listen(53)?;
    let dns = crate::proxy::Dns::tunnel(a, &["192.0.2.11:53".parse()?], Duration::from_secs(2))?;
    let server = tokio::spawn(async move {
        let mut query = [0; 1500];
        for _ in 0..2 {
            let (n, from) = udp.recv_from(&mut query).await?;
            let reply = crate::test_peer::dns_reply(&query[..n], &[], true);
            udp.send_to(&reply, from).await?;
        }
        tcp.established().await?;
        let n = usize::from(tcp.read_u16().await?);
        tcp.read_exact(&mut query[..n]).await?;
        let reply = crate::test_peer::dns_reply(&query[..n], &["192.0.2.55".parse()?], false);
        tcp.write_u16(reply.len() as u16).await?;
        tcp.write_all(&reply).await?;
        tcp.shutdown().await?;
        anyhow::Ok(())
    });
    let ips = timeout(Duration::from_secs(3), dns.lookup("example.org.", 443)).await??;
    assert_eq!(ips, ["192.0.2.55:443".parse()?]);
    timeout(Duration::from_secs(1), server).await???;
    bridge.abort();
    Ok(())
}

#[tokio::test]
async fn socks_udp_ties_the_relay_to_its_control_connection_and_one_client() -> anyhow::Result<()> {
    use crate::proxy::{self, Settings};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    let (a, left) = pair(10)?;
    let (b, right) = pair(11)?;
    let bridge = tokio::spawn(bridge(left, right));
    let server = b.udp(5353)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let settings = Settings {
        udp_timeout: Duration::from_millis(100),
        ..Settings::default()
    };
    let task = tokio::spawn(proxy::serve(
        listener,
        a.clone(),
        settings,
        std::future::pending(),
    ));
    timeout(Duration::from_secs(4), async {
        let mut tcp = TcpStream::connect(addr).await?;
        tcp.write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await?;
        let mut reply = [0; 12];
        tcp.read_exact(&mut reply).await?;
        assert_eq!(&reply[..10], &[5, 0, 5, 0, 0, 1, 127, 0, 0, 1]);
        let relay = SocketAddr::new(addr.ip(), u16::from_be_bytes([reply[10], reply[11]]));
        let client = UdpSocket::bind("127.0.0.1:0").await?;
        let other = UdpSocket::bind("127.0.0.1:0").await?;
        let mut data = [0; 128];
        let mut frame = vec![0, 0, 0, 1, 192, 0, 2, 11, 0x14, 0xe9, 7];
        client.send_to(&frame, relay).await?;
        let (n, peer) = server.recv_from(&mut data).await?;
        assert_eq!(&data[..n], &[7]);
        server.send_to(&[8], peer).await?;
        let n = client.recv(&mut data).await?;
        frame[10] = 8;
        assert_eq!(&data[..n], frame.as_slice());
        other.send_to(&frame, relay).await?;
        frame[2] = 1;
        client.send_to(&frame, relay).await?;
        client
            .send_to(&[0, 0, 0, 3, 1, b'?', 0, 53, 7], relay)
            .await?;
        let mut big = vec![0, 0, 0, 1, 192, 0, 2, 11, 0x14, 0xe9];
        big.resize(10 + 1253, 7);
        client.send_to(&big, relay).await?;
        assert!(
            timeout(Duration::from_millis(180), server.recv_from(&mut data))
                .await
                .is_err()
        );
        frame[2] = 0;
        client.send_to(&frame, relay).await?;
        let (n, peer2) = server.recv_from(&mut data).await?;
        assert_eq!(&data[..n], &[8]);
        server.send_to(&[9], peer2).await?;
        let n = client.recv(&mut data).await?;
        assert_eq!(data[n - 1], 9);
        assert_eq!(
            a.counters(),
            Counters {
                udp_sent: 2,
                udp_rejected_peer: 1,
                udp_invalid: 1,
                udp_dns_failed: 1,
                udp_too_large: 1,
                ..Default::default()
            }
        );
        drop(tcp);
        tokio::time::sleep(Duration::from_millis(50)).await;
        client.send_to(&frame, relay).await?;
        assert!(
            timeout(Duration::from_millis(100), server.recv_from(&mut data))
                .await
                .is_err()
        );
        anyhow::Ok(())
    })
    .await??;
    bridge.abort();
    task.abort();
    Ok(())
}

#[tokio::test]
async fn delayed_dns_preserves_a_burst_of_socks_datagrams() -> anyhow::Result<()> {
    use crate::proxy::{self, Dns, Settings};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    let (stack, mut link) = pair(10)?;
    let (server, mut remote) = pair(11)?;
    let echo = server.udp(5353)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let dns = UdpSocket::bind("127.0.0.1:0").await?;
    let settings = Settings {
        dns: Dns::custom(&[dns.local_addr()?], Duration::from_secs(2))?,
        ..Settings::default()
    };
    let resolver = tokio::spawn(async move {
        let mut query = [0; 1500];
        loop {
            let (n, peer) = dns.recv_from(&mut query).await.unwrap();
            let response =
                crate::test_peer::dns_reply(&query[..n], &["192.0.2.11".parse().unwrap()], false);
            tokio::time::sleep(Duration::from_millis(20)).await;
            dns.send_to(&response, peer).await.unwrap();
        }
    });
    let task = tokio::spawn(proxy::serve(
        listener,
        stack.clone(),
        settings,
        std::future::pending(),
    ));
    timeout(Duration::from_secs(5), async {
        let mut control = TcpStream::connect(addr).await?;
        control
            .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await?;
        let mut ack = [0; 12];
        control.read_exact(&mut ack).await?;
        assert_eq!(&ack[..6], &[5, 0, 5, 0, 0, 1]);
        let relay = SocketAddr::new(addr.ip(), u16::from_be_bytes([ack[10], ack[11]]));
        let client = UdpSocket::bind("127.0.0.1:0").await?;
        let mut buffer = [0; 1500];
        for count in [1u8, 4, 8, 32] {
            let name = format!("burst-{count}.example.org.");
            let mut frame = vec![0, 0, 0, 3, name.len() as u8];
            frame.extend_from_slice(name.as_bytes());
            frame.extend_from_slice(&[0x14, 0xe9, 0]);
            for i in 0..count {
                *frame.last_mut().unwrap() = i;
                client.send_to(&frame, relay).await?;
            }
            let mut replies = Vec::new();
            for i in 0..count {
                let n = timeout(Duration::from_secs(1), link.read(&mut buffer))
                    .await
                    .unwrap_or_else(|_| panic!("missing packet {i} of {count}"))?;
                assert_eq!(&buffer[16..20], &[192, 0, 2, 11]);
                assert_eq!(&buffer[22..24], &[0x14, 0xe9]);
                assert_eq!(&buffer[28..n], &[i]);
                remote.write_all(&buffer[..n]).await?;
                let (len, src) = echo.recv_from(&mut buffer).await?;
                echo.send_to(&buffer[..len], src).await?;
                let n = remote.read(&mut buffer).await?;
                replies.push(buffer[..n].to_vec());
            }
            // Deliver the entire reply burst before yielding to the relay.
            for reply in replies {
                link.write_all(&reply).await?;
            }
            for i in 0..count {
                let n = timeout(Duration::from_secs(1), client.recv(&mut buffer))
                    .await
                    .unwrap_or_else(|_| panic!("missing reply {i} of {count}"))?;
                assert_eq!(&buffer[..n], &[0, 0, 0, 1, 192, 0, 2, 11, 0x14, 0xe9, i]);
            }
        }
        anyhow::Ok(())
    })
    .await??;
    assert_eq!(
        stack.counters(),
        Counters {
            udp_sent: 45,
            udp_coalesced: 41,
            ..Counters::default()
        }
    );
    resolver.abort();
    task.abort();
    Ok(())
}

#[tokio::test]
async fn a_burst_wakes_the_waiting_device_only_once() -> anyhow::Result<()> {
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Wake},
    };
    #[derive(Default)]
    struct Calls(AtomicUsize);
    impl Wake for Calls {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    let (stack, mut dev) = pair(10)?;
    let socket = stack.udp(1555)?;
    let calls = Arc::new(Calls::default());
    let waker = Waker::from(calls.clone());
    for cycle in 1..=2 {
        assert!(dev
            .poll_frame(&mut Context::from_waker(&waker))
            .is_pending());
        for i in 0..8 {
            socket.send_to(&[i], "192.0.2.11:53".parse()?).await?;
        }
        assert_eq!(calls.0.load(Ordering::Relaxed), cycle);
        for i in 0..8 {
            let packet = std::future::poll_fn(|cx| dev.poll_frame(cx)).await;
            assert_eq!(packet.as_ref()[28], i);
        }
    }
    Ok(())
}

mod http2;
