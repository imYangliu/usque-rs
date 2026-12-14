//! A real loopback QUIC + H3 peer. Tests do not depend on a TUN device,
//! elevated privileges, an external account or a running proxy.
use crate::{
    config::Config,
    tls::{client_certificate, prepare_tls_material, KeyType, TlsMaterial},
    transport::Options,
};
use anyhow::Result;
use base64::Engine;
use boring::ssl::{SslContextBuilder, SslMethod};
use quiche::h3::{self, NameValue};
use std::time::Duration;
use tokio::net::UdpSocket;

pub(crate) struct Peer {
    pub tls: TlsMaterial,
    #[cfg(target_os = "linux")]
    pub config: Config,
    pub options: Options,
    pub requests: tokio::sync::mpsc::UnboundedReceiver<Vec<h3::Header>>,
    server: tokio::task::JoinHandle<Result<()>>,
}

struct ServerConnection {
    conn: quiche::Connection,
    http: Option<h3::Connection>,
    headers: std::collections::HashMap<u64, bool>,
    http_origins: std::collections::HashMap<u64, Vec<u8>>,
    responses: std::collections::HashMap<u64, (std::collections::VecDeque<u8>, bool)>,
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Peer {
    pub async fn start(valid_pin: bool, datagrams: bool) -> Result<Self> {
        Self::with_groups(valid_pin, datagrams, None).await
    }

    pub async fn with_groups(
        valid_pin: bool,
        datagrams: bool,
        groups: Option<&str>,
    ) -> Result<Self> {
        let key = KeyType::P256.generate()?;
        let cert = client_certificate(&key)?;
        let mut ctx = SslContextBuilder::new(SslMethod::tls())?;
        ctx.set_certificate(&cert)?;
        ctx.set_private_key(&key)?;
        let mut config =
            quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, ctx)?;
        if let Some(groups) = groups {
            config.set_curves_list(groups)?;
        }
        config.set_application_protos(h3::APPLICATION_PROTOCOL)?;
        config.set_initial_max_data(4_000_000);
        config.set_initial_max_stream_data_bidi_remote(100000);
        config.set_initial_max_stream_data_uni(100000);
        config.set_initial_max_streams_bidi(100);
        config.set_initial_max_streams_uni(100);
        config.set_max_send_udp_payload_size(1452);
        config.enable_dgram(datagrams, 64, 64);
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let local = socket.local_addr()?;
        let device = KeyType::P384.generate()?;
        let pin = if valid_pin { &key } else { &device };
        let cfg: Config = serde_json::from_value(serde_json::json!({
            "private_key":base64::engine::general_purpose::STANDARD.encode(device.private_key_to_der()?),
            "endpoint_pub_key":String::from_utf8(pin.public_key_to_pem()?)?,
            "endpoint_v4":"127.0.0.1","endpoint_v6":"::1","ipv4":"192.0.2.17","ipv6":"2001:db8::17","id":"test","access_token":""
        }))?;
        let tls = prepare_tls_material(&cfg)?;
        let options = Options {
            connect_timeout: Duration::from_secs(2),
            ..Options::new(local, "localhost")
        };
        let (tx, requests) = tokio::sync::mpsc::unbounded_channel();
        let run = async move {
            let mut recv = vec![0; 65535];
            let mut out = vec![0; 1452];
            let mut peers =
                std::collections::HashMap::<std::net::SocketAddr, ServerConnection>::new();
            loop {
                let next = peers
                    .iter()
                    .filter_map(|(addr, peer)| peer.conn.timeout_instant().map(|at| (*addr, at)))
                    .min_by_key(|(_, at)| *at);
                let timer = async {
                    match next {
                        Some((addr, at)) => {
                            tokio::time::sleep_until(at.into()).await;
                            addr
                        }
                        None => std::future::pending().await,
                    }
                };
                let addr = tokio::select! {
                    r=socket.recv_from(&mut recv)=>{
                        let (n,from)=match r {
                            Ok(pkt) => pkt,
                            // Windows reports ICMP Port Unreachable for a closed peer on the
                            // next recv_from of an unconnected UDP socket (WSAECONNRESET).
                            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                            Err(e) => return Err(e.into()),
                        };
                        if let std::collections::hash_map::Entry::Vacant(slot)=peers.entry(from) {
                            let mut cid=[0;20];
                            boring::rand::rand_bytes(&mut cid)?;
                            let conn=quiche::accept(&quiche::ConnectionId::from_ref(&cid), None,local,from,&mut config)?;
                            slot.insert(ServerConnection{conn, http:None,headers:Default::default(), http_origins:Default::default(),responses:Default::default()});
                        }
                        peers.get_mut(&from).unwrap().conn.recv(&mut recv[..n],quiche::RecvInfo{from,to:local})?;
                        from
                    }
                    addr=timer=>{
                        peers.get_mut(&addr).unwrap().conn.on_timeout();
                        addr
                    }
                };
                let ServerConnection {
                    conn,
                    http,
                    headers,
                    http_origins,
                    responses,
                } = peers.get_mut(&addr).unwrap();
                if conn.is_established() && http.is_none() {
                    let mut settings = h3::Config::new()?;
                    settings.enable_extended_connect(true);
                    *http = Some(h3::Connection::with_transport(conn, &settings)?);
                }
                if let Some(h3) = http {
                    loop {
                        match h3.poll(conn) {
                            Ok((id, h3::Event::Headers { list, .. })) => {
                                let refused = list.iter().any(|h| {
                                    h.name() == b":authority" && h.value().ends_with(b":9")
                                });
                                if list.iter().any(|h| {
                                    h.name() == b":authority"
                                        && (h.value().ends_with(b":80")
                                            || h.value().ends_with(b":8080"))
                                }) {
                                    http_origins.insert(id, Vec::new());
                                }
                                if list.iter().any(|h| {
                                    h.name() == b":authority" && h.value().ends_with(b":4321")
                                }) {
                                    h3.send_goaway(conn, id + 4)?;
                                }
                                let silent = list.iter().any(|h| {
                                    h.name() == b":authority"
                                        && h.value().starts_with(b"192.0.2.201:")
                                });
                                tx.send(list).unwrap();
                                if silent {
                                    continue;
                                }
                                headers.insert(id, refused);
                            }
                            Ok((id, h3::Event::Data)) => {
                                while let Ok(n) = h3.recv_body(conn, id, &mut recv[..4096]) {
                                    let (data, fin) = responses.entry(id).or_default();
                                    if let Some(req) = http_origins.get_mut(&id) {
                                        req.extend_from_slice(&recv[..n]);
                                        if req.ends_with(b"\r\n\r\n") {
                                            if req.windows(5).any(|w| w == b":8080") {
                                                data.extend(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                                                req.clear();
                                                continue;
                                            }
                                            data.extend(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: X-Response-Hop\r\nX-Response-Hop: test\r\n\r\n",req.len()).bytes());
                                            data.extend(req.iter());
                                            *fin = true;
                                        }
                                    } else {
                                        data.extend(&recv[..n]);
                                    }
                                }
                            }
                            Ok((id, h3::Event::Finished)) => {
                                responses.entry(id).or_default().1 = true;
                            }
                            Ok(_) => {}
                            Err(h3::Error::Done) => break,
                            Err(e) => return Err(e.into()),
                        }
                    }
                    // Observe STOP_SENDING even for streams with no pending
                    // response. quiche releases the peer's stream credit only
                    // after the application has noticed the cancellation.
                    for id in conn.writable() {
                        if matches!(
                            conn.stream_capacity(id),
                            Err(quiche::Error::StreamStopped(_))
                        ) {
                            let _ = h3.send_body(conn, id, &[], true);
                            responses.remove(&id);
                            http_origins.remove(&id);
                            headers.remove(&id);
                        }
                    }
                    headers.retain(|&id, refused| {
                        let status = if *refused { b"403" } else { b"200" };
                        matches!(
                            h3.send_response(
                                conn,
                                id,
                                &[
                                    h3::Header::new(b":status", status),
                                    h3::Header::new(b"capsule-protocol", b"?1")
                                ],
                                *refused
                            ),
                            Err(h3::Error::Done | h3::Error::StreamBlocked)
                        )
                    });
                    responses.retain(|&id, (data, fin)| {
                        if headers.contains_key(&id) || data.is_empty() && !*fin {
                            return true;
                        }
                        match h3.send_body(conn, id, data.make_contiguous(), *fin) {
                            Ok(n) => {
                                data.drain(..n);
                                !*fin || !data.is_empty()
                            }
                            Err(h3::Error::Done | h3::Error::StreamBlocked) => true,
                            Err(_) => false,
                        }
                    });
                    while let Ok(mut frame) = conn.dgram_recv_buf() {
                        echo_udp(&mut frame);
                        conn.dgram_send_buf(frame)?;
                    }
                }
                while let Ok((n, info)) = conn.send(&mut out) {
                    socket.send_to(&out[..n], info.to).await?;
                }
                if conn.is_closed() || conn.is_draining() {
                    peers.remove(&addr);
                }
            }
        };
        let server = tokio::spawn(async {
            let result: Result<()> = run.await;
            if let Err(e) = &result {
                eprintln!("test QUIC peer: {e:?}");
            }
            result
        });
        Ok(Self {
            tls,
            #[cfg(target_os = "linux")]
            config: cfg,
            options,
            requests,
            server,
        })
    }
}

/// Reverse addresses and ports on the isolated benchmark's UDP frames.
/// The two one's-complement sums are unchanged by swapping whole words.
/// Other frames retain their contents for the raw datagram tests.
fn echo_udp(frame: &mut [u8]) {
    if !frame.starts_with(&[0, 0]) {
        return;
    }
    let ip = &mut frame[2..];
    let (source, width, udp) = match ip.first().map(|b| b >> 4) {
        Some(4) if ip.len() >= 28 && ip[0] == 0x45 && ip[9] == 17 => (12, 4, 20),
        Some(6) if ip.len() >= 48 && ip[6] == 17 => (8, 16, 40),
        _ => return,
    };
    if ip[udp + 2..udp + 4] != 30455u16.to_be_bytes() {
        return;
    }
    for offset in source..source + width {
        ip.swap(offset, offset + width);
    }
    ip.swap(udp, udp + 2);
    ip.swap(udp + 1, udp + 3);
}

/// Minimal DNS responder for the loopback and the virtual network tests.
#[cfg(feature = "l4")]
pub(crate) fn dns_reply(query: &[u8], records: &[std::net::IpAddr], truncate_a: bool) -> Vec<u8> {
    let end = 12 + query[12..].iter().position(|&b| b == 0).unwrap() + 5;
    let mut reply = query[..end].to_vec();
    let a = &reply[end - 4..end - 2] == b"\x00\x01";
    let tc = truncate_a && a;
    reply[2..12].copy_from_slice(&[if tc { 0x83 } else { 0x81 }, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]);
    for record in records.iter().filter(|r| !tc && r.is_ipv4() == a) {
        reply[7] += 1;
        reply.extend_from_slice(&[
            0xc0,
            12,
            0,
            if a { 1 } else { 28 },
            0,
            1,
            0,
            0,
            0,
            60,
            0,
            if a { 4 } else { 16 },
        ]);
        match record {
            std::net::IpAddr::V4(ip) => reply.extend_from_slice(&ip.octets()),
            std::net::IpAddr::V6(ip) => reply.extend_from_slice(&ip.octets()),
        }
    }
    reply
}

#[cfg(feature = "netstack")]
pub(crate) mod credentials;
