//! Isolated doctor probe. The only physical socket is the HTTP/2 loopback.
//! Both HTTPS origins and the DNS server are virtual IP peers.
use super::*;
use crate::{
    test_peer::{credentials::credentials, dns_reply},
    tls::prepare_tls_material,
    transport::{Options, Transport, IP_SNI},
    tunnel::{IpLink, Tunnel},
};
use anyhow::{ensure, Context, Result};
use boring::ssl::SslAcceptor;
use bytes::{Bytes, BytesMut};
use tokio::net::TcpListener;
use tokio_rustls::rustls::RootCertStore;

async fn origin(server: Tcp, tls: SslAcceptor) -> Result<()> {
    server.established().await?;
    let mut stream = tokio_boring::accept(&tls, server)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await?);
        ensure!(head.len() < 8192);
    }
    ensure!(head.starts_with(b"GET /cdn-cgi/trace HTTP/1.1\r\n"));
    stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nwarp=on\n")
        .await?;
    stream.shutdown().await?;
    Ok(())
}

async fn peer(listener: TcpListener, outer: SslAcceptor, inner: SslAcceptor) -> Result<()> {
    let (socket, _) = listener.accept().await?;
    socket.set_nodelay(true)?;
    let tls = tokio_boring::accept(&outer, socket).await?;
    let mut conn = h2::server::handshake(tls).await?;
    let (request, mut reply) = conn.accept().await.context("missing CONNECT")??;
    let mut tx = reply.send_response(http::Response::new(()), false)?;
    let mut rx = request.into_body();

    let v4 = "1.1.1.1".parse()?;
    let v6 = "2001:db8::42".parse()?;
    let (a, mut dev4) = Stack::new(Some(v4), None, 1280)?;
    let (b, mut dev6) = Stack::new(None, Some(v6), 1280)?;
    let udp = a.udp(53)?;
    let services = async {
        let mut query = [0; 1280];
        for _ in 0..2 {
            let (n, addr) = udp.recv_from(&mut query).await?;
            let answer = dns_reply(&query[..n], &[v4.into(), v6.into()], false);
            udp.send_to(&answer, addr).await?;
        }
        tokio::try_join!(
            origin(a.listen(443)?, inner.clone()),
            origin(b.listen(443)?, inner)
        )?;
        std::future::pending::<Result<()>>().await
    };

    let bridge = async {
        let mut data = BytesMut::new();
        let mut a = [0; 1280];
        let mut b = [0; 1280];
        loop {
            let packet = tokio::select! {
                chunk = rx.data() => {
                    let chunk = chunk.context("closed tunnel")??;
                    rx.flow_control().release_capacity(chunk.len())?;
                    data.extend_from_slice(&chunk);
                    loop {
                        let mut r = octets::Octets::with_slice(&data);
                        let (Ok(0),Ok(n)) = (r.get_varint(),r.get_varint()) else {break};
                        if r.cap() < n as usize {break;}
                        let header = r.off();
                        let frame = data.split_to(header + n as usize);
                        let ip = &frame[header..];
                        let dev = if ip[0]>>4 == 4 {&mut dev4} else {&mut dev6};
                        dev.write_all(ip).await?;
                    }
                    continue;
                }
                n = dev4.read(&mut a) => &a[..n?],
                n = dev6.read(&mut b) => &b[..n?],
            };
            let mut frame = vec![0; packet.len() + 3];
            frame[1..3].copy_from_slice(&(0x4000 | packet.len() as u16).to_be_bytes());
            frame[3..].copy_from_slice(packet);
            tx.send_data(Bytes::from(frame), false)?;
        }
    };
    tokio::select! {
        result = services => result,
        result = bridge => result,
        _ = conn.accept() => anyhow::bail!("unexpected second session or disconnect"),
    }
}

#[tokio::test]
async fn http2_probe_runs_dns_and_both_tls_traces_on_one_tunnel() -> Result<()> {
    let (cfg, outer, _) = credentials("X25519", true)?;
    let (_, inner, cert) = credentials("X25519", false)?;
    let mut roots = RootCertStore::empty();
    roots.add(cert.to_der()?.into())?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let opts = Options {
        transport: Transport::Http2,
        ..Options::new(listener.local_addr()?, IP_SNI)
    };
    let probe = async {
        let mut tunnel =
            Tunnel::connect(&prepare_tls_material(&cfg)?, &opts, IpLink::default()).await?;
        let report = tunnel
            .probe_with_roots(&cfg, Duration::from_secs(4), roots)
            .await?;
        ensure!(report.warp_ipv4 && report.warp_ipv6);
        anyhow::Ok(())
    };
    tokio::select! {
        result = peer(listener,outer,inner) => result,
        result = probe => result,
    }
}
