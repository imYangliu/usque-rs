use super::*;
use crate::l4::Client;
use crate::test_peer::Peer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn setup(mode: Mode, auth: Option<Credentials>) -> anyhow::Result<(Peer, TcpStream)> {
    let peer = Peer::start(true, false).await?;
    let client = Client::new(peer.tls.clone(), peer.options.clone())?;
    let bind = TcpListener::bind("127.0.0.1:0").await?;
    let addr = bind.local_addr()?;
    tokio::spawn(serve(
        bind,
        client,
        Settings {
            mode,
            auth,
            ..Default::default()
        },
        std::future::pending(),
    ));
    Ok((peer, TcpStream::connect(addr).await?))
}

async fn expect(s: &mut TcpStream, want: &[u8]) -> anyhow::Result<()> {
    let mut got = vec![0; want.len()];
    timeout(Duration::from_secs(2), s.read_exact(&mut got)).await??;
    assert_eq!(got, want);
    Ok(())
}

#[tokio::test]
async fn socks5_waits_for_the_upstream_and_preserves_early_data() -> anyhow::Result<()> {
    let (_peer, mut s) = setup(Mode::Socks, None).await?;
    s.write_all(&[5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 10, 1, 187])
        .await?;
    s.write_all(b"hello").await?;
    expect(&mut s, &[5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    expect(&mut s, b"hello").await
}

#[tokio::test]
async fn socks5_refuses_udp_auth_failures_and_failed_connect() -> anyhow::Result<()> {
    for (cmd, code) in [(3, 7), (2, 7), (1, 5)] {
        let (mut peer, mut s) = setup(Mode::Socks, None).await?;
        s.write_all(&[5, 1, 0, 5, cmd, 0, 1, 192, 0, 2, 10, 0, 9])
            .await?;
        expect(&mut s, &[5, 0, 5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        assert_eq!(peer.requests.try_recv().is_ok(), cmd == 1);
    }
    for (pw, rc) in [(b'x', 1), (b'p', 0)] {
        let (mut peer, mut s) = setup(Mode::Socks, Some(Credentials::new("u", "p")?)).await?;
        s.write_all(&[5, 2, 0, 2, 1, 1, b'u', 1, pw]).await?;
        expect(&mut s, &[5, 2, 1, rc]).await?;
        assert!(peer.requests.try_recv().is_err());
    }
    Ok(())
}

async fn status(s: &mut TcpStream) -> anyhow::Result<u16> {
    timeout(Duration::from_secs(2), async {
        let mut data = Vec::new();
        while data.len() < 8192 && !data.ends_with(b"\r\n\r\n") {
            data.push(s.read_u8().await?);
        }
        let head = std::str::from_utf8(&data)?;
        Ok(head.split_ascii_whitespace().nth(1).unwrap().parse()?)
    })
    .await?
}

#[tokio::test]
async fn http_connect_checks_auth_target_and_delivers_pipelined_data() -> anyhow::Result<()> {
    for (target, secret, code) in [
        ("192.0.2.10:443", "bad", 407),
        ("192.0.2.10:9", "dTpw", 502),
        ("[2001:db8::4]:443", "dTpw", 200),
    ] {
        let (mut peer, mut s) = setup(Mode::Http, Some(Credentials::new("u", "p")?)).await?;
        s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {secret}\r\n\r\nearly").as_bytes()).await?;
        assert_eq!(status(&mut s).await?, code);
        if code == 200 {
            expect(&mut s, b"early").await?;
        }
        assert_eq!(peer.requests.try_recv().is_ok(), code != 407);
    }
    Ok(())
}

#[test]
fn public_listener_requires_real_credentials() {
    let mut cfg = Settings::default();
    assert!(cfg.validate("127.0.0.1".parse().unwrap()).is_ok());
    assert!(cfg.validate("::1".parse().unwrap()).is_ok());
    assert!(cfg.validate("0.0.0.0".parse().unwrap()).is_err());
    assert!(Credentials::new("u", "").is_err());
    cfg.auth = Some(Credentials::new("u", "p").unwrap());
    assert!(cfg.validate("::".parse().unwrap()).is_ok());
}

#[tokio::test]
async fn plain_http_uses_origin_form_and_never_relays_proxy_credentials() -> anyhow::Result<()> {
    let (_peer, mut s) = setup(Mode::Http, Some(Credentials::new("u", "p")?)).await?;
    s.write_all(b"GET http://192.0.2.1/s?q=1 HTTP/1.1\r\nHost: wrong.example\r\nConnection: close,x-remove\r\nX-Remove: secret\r\nProxy-Authorization: Basic dTpw\r\nProxy-Connection: keep-alive\r\nAuthorization: origin\r\n\r\n").await?;
    let mut data = Vec::new();
    timeout(Duration::from_secs(3), s.read_to_end(&mut data)).await??;
    let response = String::from_utf8(data)?.to_ascii_lowercase();
    assert!(response.starts_with("http/1.1 200"), "{response}");
    assert!(response.contains("get /s?q=1 http/1.1\r\n"));
    assert!(response.contains("host: 192.0.2.1"));
    assert!(response.contains("authorization: origin"));
    for omit in [
        "wrong.example",
        "x-remove",
        "proxy-authorization",
        "proxy-connection",
        "x-response-hop",
    ] {
        assert!(!response.contains(omit), "{response}");
    }
    Ok(())
}

#[cfg(feature = "netstack")]
#[tokio::test]
async fn target_selection_keeps_ipv6_when_a_records_fill_the_budget() -> anyhow::Result<()> {
    use crate::netstack::Stack;
    use tokio::net::UdpSocket;
    let server = UdpSocket::bind("127.0.0.1:0").await?;
    let dns = Dns::custom(&[server.local_addr()?], Duration::from_secs(1))?;
    let echo = tokio::spawn(async move {
        let mut query = [0; 1500];
        let records = [
            "192.0.2.1",
            "192.0.2.2",
            "192.0.2.3",
            "192.0.2.4",
            "2001:db8::99",
        ]
        .map(|s| s.parse().unwrap());
        for _ in 0..2 {
            let (n, from) = server.recv_from(&mut query).await?;
            server
                .send_to(
                    &crate::test_peer::dns_reply(&query[..n], &records, false),
                    from,
                )
                .await?;
        }
        anyhow::Ok(())
    });
    let cfg = Arc::new(Settings {
        dns,
        ..Settings::default()
    });
    for v4 in [None, Some("192.0.2.7".parse()?)] {
        let (stack, _dev) = Stack::new(v4, Some("2001:db8::7".parse()?), 1280)?;
        let dialer = Dialer {
            events: None,
            client: stack.into(),
            cfg: cfg.clone(),
        };
        let result = dialer.resolve("example.org.", 443).await?;
        let v6 = "[2001:db8::99]:443".parse()?;
        if v4.is_none() {
            assert_eq!(result, [v6]);
            assert_eq!(
                dialer.resolve("192.0.2.3", 443).await.unwrap_err().kind(),
                io::ErrorKind::NetworkUnreachable
            );
        } else {
            assert_eq!(result.len(), 4);
            assert_eq!(result[1], v6);
        }
    }
    timeout(Duration::from_secs(2), echo).await???;
    Ok(())
}

#[tokio::test]
async fn plain_http_does_not_pin_a_socket_per_visited_origin() -> anyhow::Result<()> {
    let (peer, mut client) = setup(Mode::Http, None).await?;
    timeout(Duration::from_secs(3), async {
        for _ in 0..2 {
            client
                .write_all(b"GET http://192.0.2.4:8080/ HTTP/1.1\r\nHost: 192.0.2.4:8080\r\n\r\n")
                .await?;
            assert_eq!(status(&mut client).await?, 200);
            expect(&mut client, b"ok").await?;
        }
        assert_eq!(peer.requests.len(), 2);
        anyhow::Ok(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn a_silent_first_target_does_not_use_the_entire_connection_deadline() -> anyhow::Result<()> {
    use tokio::net::UdpSocket;
    let server = UdpSocket::bind("127.0.0.1:0").await?;
    let dns = Dns::custom(&[server.local_addr()?], Duration::from_secs(1))?;
    let echo = tokio::spawn(async move {
        let mut query = [0; 1500];
        let records = ["192.0.2.201", "2001:db8::42"].map(|s| s.parse().unwrap());
        for _ in 0..2 {
            let (n, from) = server.recv_from(&mut query).await?;
            server
                .send_to(
                    &crate::test_peer::dns_reply(&query[..n], &records, false),
                    from,
                )
                .await?;
        }
        anyhow::Ok(())
    });
    let peer = Peer::start(true, false).await?;
    let dialer = Dialer {
        events: None,
        client: Client::new(peer.tls.clone(), peer.options.clone())?.into(),
        cfg: Arc::new(Settings {
            dns,
            connect_timeout: Duration::from_secs(3),
            ..Settings::default()
        }),
    };
    let mut stream = timeout(
        Duration::from_millis(1200),
        dialer.connect("example.org.", 443),
    )
    .await??;
    assert_eq!(peer.requests.len(), 2);
    stream.write_all(b"v6").await?;
    let mut reply = [0; 2];
    timeout(Duration::from_secs(1), stream.read_exact(&mut reply)).await??;
    assert_eq!(&reply, b"v6");
    echo.await??;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn l4_hooks_run_in_order_only_for_accepted_streams() -> anyhow::Result<()> {
    use std::{fs, os::unix::fs::PermissionsExt};
    let peer = Peer::start(true, false).await?;
    let client = Client::new(peer.tls.clone(), peer.options.clone())?;
    let dir = tempfile::tempdir()?;
    let script = dir.path().join("hook with spaces");
    fs::write(
        &script,
        br#"#!/bin/sh
test -z "$HOME" || exit 1
printf '%s %s %s\n' "$USQUE_EVENT" "$USQUE_MODE" "$USQUE_TARGET" >> "$0.log"
"#,
    )?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700))?;
    let hooks = crate::hooks::Hooks {
        mode: "l4-socks",
        connect: Some(script.clone()),
        disconnect: Some(script.clone()),
        interface: String::new(),
        ipv4: "192.0.2.11".into(),
        ipv6: String::new(),
    };
    let bind = TcpListener::bind("127.0.0.1:0").await?;
    let addr = bind.local_addr()?;
    let (stop, done) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(serve(
        bind,
        client,
        Settings {
            stream_hooks: Some((hooks, peer.options.endpoint)),
            ..Default::default()
        },
        async {
            let _ = done.await;
        },
    ));
    for (port, code) in [(9, 5), (77, 0)] {
        let mut sock = TcpStream::connect(addr).await?;
        sock.write_all(&[5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 20, 0, port])
            .await?;
        expect(&mut sock, &[5, 0, 5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        sock.shutdown().await?;
        timeout(Duration::from_secs(2), sock.read_to_end(&mut Vec::new())).await??;
    }
    stop.send(()).unwrap();
    timeout(Duration::from_secs(3), task).await???;
    assert_eq!(
        fs::read_to_string(script.with_extension("log"))?,
        "connect l4-socks 192.0.2.20:77\ndisconnect l4-socks 192.0.2.20:77\n"
    );
    Ok(())
}

#[tokio::test]
async fn exhausted_l4_capacity_is_visible_to_both_http_request_types() -> anyhow::Result<()> {
    let peer = Peer::start(true, false).await?;
    let client = Client::new(peer.tls.clone(), peer.options.clone())?;
    let mut held = Vec::new();
    for _ in 0..5 {
        let mut stream = client.connect("192.0.2.2:4321".parse()?).await?;
        stream.write_all(b"first").await?;
        let mut response = [0; 5];
        stream.read_exact(&mut response).await?;
        held.push(stream);
    }
    let bind = TcpListener::bind("127.0.0.1:0").await?;
    let addr = bind.local_addr()?;
    let task = tokio::spawn(serve(
        bind,
        client,
        Settings {
            mode: Mode::Http,
            ..Settings::default()
        },
        std::future::pending(),
    ));
    for request in [
        "CONNECT 192.0.2.10:443 HTTP/1.1\r\nHost: 192.0.2.10:443\r\n\r\n",
        "GET http://192.0.2.10/ HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n",
    ] {
        let mut socket = TcpStream::connect(addr).await?;
        socket.write_all(request.as_bytes()).await?;
        assert_eq!(
            timeout(Duration::from_millis(500), status(&mut socket)).await??,
            503
        );
    }
    assert_eq!(peer.requests.len(), held.len());
    task.abort();
    Ok(())
}
