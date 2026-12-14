//! Loopback only. Verify the public API and the actual CLI against a TLS peer.
#[path = "../src/test_peer/credentials.rs"]
mod fixture;
use anyhow::{ensure, Context, Result};
use bytes::{Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender},
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use usque_rs::{
    config::Config,
    tls::{prepare_tls_material, KeyType},
    transport::{Options, Transport, IP_SNI},
    tunnel::{maintain, IpLink, Tunnel, TunnelOptions},
};

const GROUPS: &str = "X25519MLKEM768:X25519";
const LIMIT: Duration = Duration::from_secs(4);

struct Peer {
    config: Config,
    options: Options,
    events: UnboundedReceiver<String>,
    task: JoinHandle<()>,
    closed: UnboundedReceiver<()>,
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Peer {
    async fn start() -> Result<Self> {
        Self::with(GROUPS, true, 200).await
    }

    async fn with(groups: &str, alpn: bool, status: u16) -> Result<Self> {
        let (config, acceptor, _) = fixture::credentials(groups, alpn)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let options = Options {
            transport: Transport::Http2,
            connect_timeout: LIMIT,
            ..Options::new(listener.local_addr()?, IP_SNI)
        };
        let (tx, events) = unbounded_channel();
        let (done, closed) = unbounded_channel();
        let task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    pair = listener.accept() => {
                        let (tcp, _) = pair.unwrap();
                        conns.spawn(serve_connection(tcp, acceptor.clone(), tx.clone(), status));
                    }
                    result = conns.join_next(), if !conns.is_empty() => {
                        let _ = done.send(());
                        if let Err(e) = result.unwrap().unwrap() {eprintln!("loopback peer: {e:#}");}
                    }
                }
            }
        });
        Ok(Self {
            config,
            options,
            events,
            task,
            closed,
        })
    }

    async fn tunnel(&self) -> Result<Tunnel> {
        Tunnel::connect(
            &prepare_tls_material(&self.config)?,
            &self.options,
            IpLink::default(),
        )
        .await
    }

    async fn event(&mut self) -> Result<String> {
        timeout(LIMIT, self.events.recv())
            .await?
            .context("peer stopped")
    }

    #[cfg(feature = "l4")]
    fn client(&self) -> Result<usque_rs::l4::Client> {
        usque_rs::l4::Client::new(prepare_tls_material(&self.config)?, self.options.clone())
    }
}

async fn serve_connection(
    tcp: tokio::net::TcpStream,
    acceptor: boring::ssl::SslAcceptor,
    tx: UnboundedSender<String>,
    status: u16,
) -> Result<()> {
    tcp.set_nodelay(true)?;
    let tls = tokio_boring::accept(&acceptor, tcp).await?;
    let mut conn = h2::server::Builder::new()
        .initial_window_size(if status == 201 { 0 } else { 65535 })
        .handshake(tls)
        .await?;
    let mut tasks = JoinSet::new();
    while let Some(next) = conn.accept().await {
        let (req, mut reply) = next?;
        ensure!(req.method() == http::Method::CONNECT);
        ensure!(req.uri().scheme().is_none() && req.uri().path_and_query().is_none());
        ensure!(req.extensions().get::<h2::ext::Protocol>().is_none());
        ensure!(!req.body().is_end_stream());
        let addr = req
            .uri()
            .authority()
            .context("missing authority")?
            .to_string();
        let ip = addr == "cloudflareaccess.com:443";
        if ip {
            ensure!(req.headers().len() == 3);
            ensure!(req.headers()["cf-connect-proto"] == "cf-connect-ip");
            ensure!(req.headers()["pq-enabled"] == "false");
            ensure!(req.headers()["user-agent"] == "");
        } else {
            ensure!(req.headers().is_empty());
            addr.parse::<std::net::SocketAddr>()?;
        }
        tx.send(addr.clone())?;
        if addr.ends_with(":4321") {
            conn.graceful_shutdown();
        }
        let tx = tx.clone();
        if addr.ends_with(":9999") {
            tasks.spawn(async move {
                let _request = req;
                let reason = std::future::poll_fn(|cx| reply.poll_reset(cx)).await?;
                tx.send(format!("reset {reason:?}"))?;
                anyhow::Ok(())
            });
            continue;
        }
        let code = if addr.ends_with(":9") { 403 } else { status };
        let response = http::Response::builder().status(code).body(())?;
        let send = reply.send_response(response, code >= 300)?;
        if code < 300 {
            tasks.spawn(echo(req.into_body(), send, ip, tx));
        }
    }
    Ok(())
}

async fn echo(
    mut recv: RecvStream,
    mut send: SendStream<Bytes>,
    ip: bool,
    events: UnboundedSender<String>,
) -> Result<()> {
    let mut data = BytesMut::new();
    if ip {
        // Split unknown capsule header and value, then send one invalid IP.
        for part in [&[0x40][..], &[7, 3, 1], &[2, 3, 0, 1, 0]] {
            send.send_data(Bytes::copy_from_slice(part), false)?;
        }
    }
    while let Some(chunk) = recv.data().await {
        let chunk = match chunk {
            Ok(chunk) => chunk,
            Err(e) => {
                events.send(format!(
                    "reset {:?}",
                    e.reason().unwrap_or(h2::Reason::INTERNAL_ERROR)
                ))?;
                return Ok(());
            }
        };
        recv.flow_control().release_capacity(chunk.len())?;
        if !ip {
            send.send_data(chunk, false)?;
            continue;
        }
        data.extend_from_slice(&chunk);
        loop {
            // Independent wire check, including the first raw IP byte.
            let mut reader = octets::Octets::with_slice(&data);
            let Ok(kind) = reader.get_varint() else { break };
            ensure!(kind == 0);
            let Ok(len) = reader.get_varint() else { break };
            let header = reader.off();
            if reader.cap() < len as usize {
                break;
            }
            let mut frame = data.split_to(header + len as usize);
            let packet = &mut frame[header..];
            let version = usque_rs::packet::validate_incoming(packet)?;
            let (src, width, udp) = if version == 4 {
                (12, 4, 20)
            } else {
                (8, 16, 40)
            };
            if packet.len() >= udp + 8 {
                if packet[udp + 2..udp + 4] == 30455u16.to_be_bytes() {
                    for i in src..src + width {
                        packet.swap(i, i + width);
                    }
                    packet.swap(udp, udp + 2);
                    packet.swap(udp + 1, udp + 3);
                } else if packet[udp + 2..udp + 4] == 53u16.to_be_bytes() {
                    events.send("DNS".into())?;
                    send.send_reset(h2::Reason::CANCEL);
                    return Ok(());
                }
            }
            send.send_data(frame.split_to(2).freeze(), false)?;
            send.send_data(frame.freeze(), false)?;
        }
    }
    send.send_data(Bytes::new(), true)?;
    Ok(())
}

#[tokio::test]
async fn http2_doctor() -> Result<()> {
    let mut peer = Peer::start().await?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("test.json");
    peer.config.save_new(path.to_str().unwrap())?;
    for probe in [false, true] {
        if probe && !cfg!(feature = "netstack") {
            continue;
        }
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_usque-rs"));
        command
            .kill_on_drop(true)
            .arg("-c")
            .arg(&path)
            .args(["doctor", "--json", "--http2", "--require-pq", "-P"])
            .arg(peer.options.endpoint.port().to_string());
        if probe {
            command.arg("--probe");
        }
        let output = timeout(LIMIT, command.output()).await??;
        let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(report["transport"], "http2");
        assert_eq!(peer.event().await?, "cloudflareaccess.com:443");
        if probe {
            // This peer deliberately resets on DNS. The real CLI must fail
            // closed rather than consult the host resolver or fake a trace.
            assert_eq!(peer.event().await?, "DNS");
            assert!(!output.status.success());
            assert_eq!(report["ok"], false);
        } else {
            assert!(output.status.success(), "{output:?}");
            assert_eq!(report["pin_verified"], true);
            assert_eq!(report["key_exchange"], "X25519MLKEM768");
            assert!(report["handshake_ms"].is_u64());
            assert_eq!(report["connect_ip"], "ok");
            assert_eq!(report["max_ip_datagram"], 1280);
            assert!(report["udp_pmtu"].is_null());
        }
    }
    Ok(())
}

#[tokio::test]
async fn http2_pin_alpn_status_and_strict_pq() -> Result<()> {
    let mut peer = Peer::start().await?;
    peer.config.endpoint_pub_key =
        String::from_utf8(KeyType::P256.generate()?.public_key_to_pem()?)?;
    let err = peer.tunnel().await.err().unwrap();
    assert!(format!("{err:#}").contains("pinned"), "{err:#}");
    assert!(peer.events.is_empty());
    let peer = Peer::with(GROUPS, false, 200).await?;
    assert!(peer
        .tunnel()
        .await
        .err()
        .unwrap()
        .to_string()
        .contains("ALPN"));
    let peer = Peer::with(GROUPS, true, 403).await?;
    assert!(peer
        .tunnel()
        .await
        .err()
        .unwrap()
        .to_string()
        .contains("403"));
    let mut peer = Peer::with("X25519", true, 200).await?;
    peer.options.require_pq = true;
    assert!(peer.tunnel().await.is_err());
    assert!(peer.events.is_empty());
    peer.options.require_pq = false;
    assert_eq!(peer.tunnel().await?.key_exchange(), "X25519");
    Ok(())
}

#[tokio::test]
async fn http2_cold_packet_and_keepalive() -> Result<()> {
    let mut peer = Peer::start().await?;
    peer.options.idle_timeout = Duration::from_millis(200);
    peer.options.keepalive = Duration::from_millis(35);
    let tls = prepare_tls_material(&peer.config)?;
    let (mut app, mut dev) = tokio::io::duplex(4096);
    let transfer = async {
        for _ in 0..2 {
            let mut packet = [0u8; 1280];
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&1240u16.to_be_bytes());
            packet[7] = 64;
            app.write_all(&packet).await?;
            let mut reply = [0; 1280];
            app.read_exact(&mut reply).await?;
            packet[7] = 63;
            assert_eq!(packet, reply);
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        anyhow::Ok(())
    };
    let opts = TunnelOptions::default();
    tokio::select! {
        r = maintain(&mut dev,&tls,&peer.options,&opts,std::future::pending()) => anyhow::bail!("{r:?}"),
        r = timeout(LIMIT,transfer) => r??,
    }
    assert_eq!(peer.events.len(), 1);
    Ok(())
}

#[tokio::test]
async fn http2_idle_reconnects_without_leaking_a_connection() -> Result<()> {
    let mut peer = Peer::start().await?;
    peer.options.idle_timeout = Duration::from_millis(100);
    peer.options.keepalive = Duration::ZERO;
    let tls = prepare_tls_material(&peer.config)?;
    let (_app, mut dev) = tokio::io::duplex(4096);
    let opts = TunnelOptions {
        always_reconnect: true,
        reconnect_delay: Duration::ZERO,
        ..Default::default()
    };
    let net = peer.options.clone();
    let shutdown = async {
        for _ in 0..2 {
            assert_eq!(peer.event().await.unwrap(), "cloudflareaccess.com:443");
        }
    };
    timeout(LIMIT, maintain(&mut dev, &tls, &net, &opts, shutdown)).await??;
    for _ in 0..2 {
        timeout(LIMIT, peer.closed.recv())
            .await?
            .context("peer stopped")?;
    }
    Ok(())
}

#[cfg(feature = "netstack")]
#[tokio::test]
async fn http2_virtual_tun_dual_stack_bursts_cross_stream_windows() -> Result<()> {
    use hickory_resolver::net::runtime::DnsUdpSocket;
    use usque_rs::{netstack::Stack, tunnel::maintain_userspace};
    let peer = Peer::start().await?;
    let tls = prepare_tls_material(&peer.config)?;
    let (stack, mut dev) = Stack::new(
        Some(peer.config.ipv4.parse()?),
        Some(peer.config.ipv6.parse()?),
        1280,
    )?;
    let socket = stack.udp(11223)?;
    let exchange = async {
        for target in ["192.0.2.11:30455", "[2001:db8::11]:30455"] {
            let addr = target.parse()?;
            for batch in 0..16 {
                for id in 0..16 {
                    socket.send_to(&[batch * 16 + id; 1160], addr).await?;
                }
                for id in 0..16 {
                    let mut buf = [0; 1280];
                    let (len, from) = socket.recv_from(&mut buf).await?;
                    ensure!(from == addr && buf[..len] == [batch * 16 + id; 1160]);
                }
            }
        }
        anyhow::Ok(())
    };
    let opts = TunnelOptions::default();
    tokio::select! {
        r = maintain_userspace(&mut dev,&tls,&peer.options,&opts,std::future::pending()) => anyhow::bail!("{r:?}"),
        r = timeout(LIMIT,exchange) => r??,
    }
    assert_eq!(peer.events.len(), 1);
    Ok(())
}

#[cfg(feature = "l4")]
mod l4 {
    use super::*;
    use tokio::net::TcpStream;
    use usque_rs::{
        l4::Client,
        proxy::{serve, Mode, Settings},
    };

    #[tokio::test]
    async fn http2_half_close_flow_control_and_cancellation() -> Result<()> {
        let mut peer = Peer::start().await?;
        let client = peer.client()?;
        assert!(peer.events.is_empty());
        let stalled = client.connect("192.0.2.1:9999".parse()?);
        let mut stalled = Box::pin(stalled);
        tokio::select! {
            result = &mut stalled => anyhow::bail!("unexpected dial {:?}", result.err()),
            event = peer.event() => assert_eq!(event?,"192.0.2.1:9999"),
        }
        let mut open = client.connect("[2001:db8::2]:443".parse()?).await?;
        assert_eq!(peer.event().await?, "[2001:db8::2]:443");
        drop(stalled);
        assert_eq!(peer.event().await?, "reset CANCEL");
        let abandoned = client.connect("192.0.2.5:443".parse()?).await?;
        assert_eq!(peer.event().await?, "192.0.2.5:443");
        drop(abandoned);
        assert_eq!(peer.event().await?, "reset CANCEL");
        let refused = client.connect("192.0.2.5:9".parse()?).await.err().unwrap();
        assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
        let data: Vec<_> = (0..1_200_000).map(|i| (i % 251) as u8).collect();
        let mut received = Vec::new();
        timeout(LIMIT, async {
            let (mut read, mut write) = tokio::io::split(&mut open);
            tokio::try_join!(
                async {
                    write.write_all(&data).await?;
                    write.shutdown().await
                },
                read.read_to_end(&mut received)
            )
        })
        .await??;
        assert!(data == received);
        Ok(())
    }

    async fn proxy(client: &Client, mode: Mode) -> Result<TcpStream> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(serve(
            listener,
            client.clone(),
            Settings {
                mode,
                ..Default::default()
            },
            std::future::pending(),
        ));
        Ok(TcpStream::connect(addr).await?)
    }

    async fn http(client: &Client, code: u16) -> Result<TcpStream> {
        let mut stream = proxy(client, Mode::Http).await?;
        stream
            .write_all(b"CONNECT 192.0.2.1:443 HTTP/1.1\r\nHost: 192.0.2.1:443\r\n\r\nhello")
            .await?;
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            headers.push(stream.read_u8().await?);
            ensure!(headers.len() < 8192);
        }
        assert!(headers.starts_with(format!("HTTP/1.1 {code}").as_bytes()));
        Ok(stream)
    }

    #[tokio::test]
    async fn http2_socks_and_http_proxy() -> Result<()> {
        let peer = Peer::start().await?;
        let client = peer.client()?;
        timeout(LIMIT, async {
            let mut socks = proxy(&client, Mode::Socks).await?;
            socks
                .write_all(&[5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 10, 1, 187])
                .await?;
            socks.write_all(b"hello").await?;
            let mut response = [0; 12];
            socks.read_exact(&mut response).await?;
            assert_eq!(response, [5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
            let mut http = http(&client, 200).await?;
            for stream in [&mut socks, &mut http] {
                let mut reply = [0; 5];
                stream.read_exact(&mut reply).await?;
                assert_eq!(&reply, b"hello");
            }
            anyhow::Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn http2_goaway_draining_exhaustion_and_recovery() -> Result<()> {
        let peer = Peer::start().await?;
        let client = peer.client()?;
        timeout(LIMIT, async {
            let mut held = Vec::new();
            for _ in 0..5 {
                let mut stream = client.connect("192.0.2.1:4321".parse()?).await?;
                stream.write_all(b"a").await?;
                assert_eq!(stream.read_u8().await?, b'a');
                held.push(stream);
            }
            let target = "192.0.2.2:443".parse()?;
            let busy = timeout(Duration::from_millis(300), client.connect(target)).await?;
            assert_eq!(busy.err().unwrap().kind(), std::io::ErrorKind::WouldBlock);
            timeout(Duration::from_millis(500), http(&client, 503)).await??;
            assert_eq!(peer.events.len(), 5);
            held.pop();
            held.push(client.connect(target).await?);
            for mut stream in held {
                stream.write_all(b"b").await?;
                assert_eq!(stream.read_u8().await?, b'b');
            }
            anyhow::Ok(())
        })
        .await?
    }
}

#[tokio::test]
async fn http2_mtu_feedback_and_zero_window_timeout() -> Result<()> {
    // The 201 fixture accepts CONNECT but advertises zero send credit.
    let mut peer = Peer::with(GROUPS, true, 201).await?;
    let tls = prepare_tls_material(&peer.config)?;
    let net = peer.options.clone();
    let (mut app, mut dev) = tokio::io::duplex(4096);
    let opts = TunnelOptions {
        always_reconnect: true,
        reconnect_delay: Duration::ZERO,
        ..Default::default()
    };
    let exchange = async {
        assert_eq!(peer.event().await?, "cloudflareaccess.com:443");
        let mut packet = [0u8; 1281];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&1241u16.to_be_bytes());
        packet[7] = 64;
        app.write_all(&packet).await?;
        let mut reply = [0; 1280];
        app.read_exact(&mut reply).await?;
        assert_eq!(reply[40], 2);
        assert_eq!(&reply[44..48], &1280u32.to_be_bytes());
        packet[4..6].copy_from_slice(&1240u16.to_be_bytes());
        app.write_all(&packet[..1280]).await?;
        assert_eq!(peer.event().await?, "cloudflareaccess.com:443");
        anyhow::Ok(())
    };
    tokio::select! {
        r = maintain(&mut dev,&tls,&net,&opts,std::future::pending()) => anyhow::bail!("{r:?}"),
        r = timeout(LIMIT,exchange) => r?,
    }
}
