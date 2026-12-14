//! SOCKS5 CONNECT (RFC 1928) and username/password (RFC 1929).
use super::{invalid_target, Dialer};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};
use tokio::{
    io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

async fn field(s: &mut TcpStream) -> io::Result<Vec<u8>> {
    let len = s.read_u8().await?;
    let mut buf = vec![0; usize::from(len)];
    s.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn reply(s: &mut TcpStream, code: u8) -> io::Result<()> {
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

enum Request {
    Connect(String, u16),
    #[cfg(feature = "netstack")]
    Associate(u16),
}

async fn request(s: &mut TcpStream, dialer: &Dialer) -> io::Result<Option<Request>> {
    if s.read_u8().await? != 5 {
        return Ok(None);
    }
    let methods = field(s).await?;
    let method = if dialer.cfg.auth.is_some() { 2 } else { 0 };
    if !methods.contains(&method) {
        s.write_all(&[5, 255]).await?;
        return Ok(None);
    }
    s.write_all(&[5, method]).await?;
    if let Some(auth) = &dialer.cfg.auth {
        let ver = s.read_u8().await?;
        let user = field(s).await?;
        let pass = field(s).await?;
        let valid = ver == 1 && auth.verify(&user, &pass);
        s.write_all(&[1, u8::from(!valid)]).await?;
        if !valid {
            return Ok(None);
        }
    }
    let mut header = [0; 4];
    s.read_exact(&mut header).await?;
    if header[0] != 5 || header[2] != 0 {
        reply(s, 1).await?;
        return Ok(None);
    }
    if header[1] != 1 && !(header[1] == 3 && dialer.client.supports_udp()) {
        reply(s, 7).await?;
        return Ok(None);
    }
    let host = match header[3] {
        1 => Ipv4Addr::from(s.read_u32().await?).to_string(),
        4 => Ipv6Addr::from(s.read_u128().await?).to_string(),
        3 => String::from_utf8(field(s).await?).map_err(|_| invalid_target())?,
        _ => {
            reply(s, 8).await?;
            return Ok(None);
        }
    };
    let port = s.read_u16().await?;
    #[cfg(feature = "netstack")]
    if header[1] == 3 {
        return Ok(Some(Request::Associate(port)));
    }
    Ok(Some(Request::Connect(host, port)))
}

async fn close_gracefully(s: &mut TcpStream) {
    // Drain any already-buffered pipelined request bytes so Windows sends FIN
    // instead of RST when closing right after an error reply.
    let mut scratch = [0u8; 256];
    while matches!(s.try_read(&mut scratch), Ok(n) if n > 0) {}
    let _ = s.shutdown().await;
}

pub(super) async fn handle(mut s: TcpStream, dialer: Dialer) -> anyhow::Result<()> {
    let Some(request) = timeout(Duration::from_secs(10), request(&mut s, &dialer)).await?? else {
        close_gracefully(&mut s).await;
        return Ok(());
    };
    let (host, port) = match request {
        Request::Connect(host, port) => (host, port),
        #[cfg(feature = "netstack")]
        Request::Associate(port) => return super::udp::relay(s, dialer, port).await,
    };
    match dialer.connect(&host, port).await {
        Ok(mut remote) => {
            reply(&mut s, 0).await?;
            copy_bidirectional(&mut s, &mut remote).await?;
        }
        Err(e) => {
            let code = match e.kind() {
                io::ErrorKind::PermissionDenied => 2,
                io::ErrorKind::NetworkUnreachable => 3,
                io::ErrorKind::InvalidInput => 8,
                io::ErrorKind::ConnectionRefused => 5,
                io::ErrorKind::TimedOut => 6,
                io::ErrorKind::NotFound | io::ErrorKind::HostUnreachable => 4,
                _ => 1,
            };
            reply(&mut s, code).await?;
            close_gracefully(&mut s).await;
        }
    }
    Ok(())
}
