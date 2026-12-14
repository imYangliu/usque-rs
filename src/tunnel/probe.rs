//! An opt-in end-to-end check. The HTTP client is connected directly to
//! smoltcp, without system routing, environment proxy settings or host DNS.
use super::Tunnel;
use crate::{config::Config, netstack::Stack, proxy::Dns};
use anyhow::{ensure, Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{client::conn::http1, Request};
use hyper_util::rt::TokioIo;
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::time::timeout;
use tokio_rustls::{
    rustls::{ClientConfig, RootCertStore},
    TlsConnector,
};
use tokio_util::task::AbortOnDropHandle;

const HOST: &str = "www.cloudflare.com";

#[derive(serde::Serialize)]
pub struct Probe {
    pub dns_ms: u64,
    pub https_ipv4_ms: u64,
    pub https_ipv6_ms: u64,
    pub warp_ipv4: bool,
    pub warp_ipv6: bool,
}

fn active(body: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    let mut markers = text.lines().filter_map(|line| line.strip_prefix("warp="));
    matches!(markers.next(), Some("on" | "plus")) && markers.next().is_none()
}

async fn trace(stack: &Stack, connector: TlsConnector, addr: SocketAddr) -> Result<u64> {
    let start = Instant::now();
    let stream = stack.connect(addr).await?;
    let tls = connector.connect(HOST.try_into()?, stream).await?;
    let (mut sender, conn) = http1::handshake(TokioIo::new(tls)).await?;
    let _driver = AbortOnDropHandle::new(tokio::spawn(conn));
    let request = Request::get("/cdn-cgi/trace")
        .header("Host", HOST)
        .header("Connection", "close")
        .body(Empty::<Bytes>::new())?;
    let response = sender.send_request(request).await?;
    ensure!(response.status().is_success(), "trace request failed");
    let body = Limited::new(response.into_body(), 16384)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("invalid trace response"))?
        .to_bytes();
    ensure!(active(&body), "trace did not confirm WARP");
    Ok(start.elapsed().as_millis() as u64)
}

impl Tunnel {
    /// Run DNS, TLS and HTTPS using this exact CONNECT-IP session.
    pub async fn probe(&mut self, cfg: &Config, deadline: Duration) -> Result<Probe> {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        self.probe_with_roots(cfg, deadline, roots).await
    }

    pub(crate) async fn probe_with_roots(
        &mut self,
        cfg: &Config,
        deadline: Duration,
        roots: RootCertStore,
    ) -> Result<Probe> {
        let (stack, mut tun) = Stack::new(Some(cfg.ipv4.parse()?), Some(cfg.ipv6.parse()?), 1280)?;
        let dns = Dns::tunnel(stack.clone(), &["1.1.1.1:53".parse()?], deadline)?;
        let checks = async {
            let start = Instant::now();
            let addrs = dns.lookup(HOST, 443).await.context("tunneled DNS failed")?;
            let dns_ms = start.elapsed().as_millis() as u64;
            let v4 = addrs
                .iter()
                .find(|a| a.is_ipv4())
                .context("missing DNS A record")?;
            let v6 = addrs
                .iter()
                .find(|a| a.is_ipv6())
                .context("missing DNS AAAA record")?;
            let client = ClientConfig::builder_with_provider(Arc::new(
                tokio_rustls::rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(client));
            let https_ipv4_ms = trace(&stack, connector.clone(), *v4)
                .await
                .context("tunneled IPv4 HTTPS trace failed")?;
            let https_ipv6_ms = trace(&stack, connector, *v6)
                .await
                .context("tunneled IPv6 HTTPS trace failed")?;
            Ok(Probe {
                dns_ms,
                https_ipv4_ms,
                https_ipv6_ms,
                warp_ipv4: true,
                warp_ipv6: true,
            })
        };
        let mut pending = None;
        tokio::select! {
            end=self.forward(&mut tun,&mut pending,Duration::ZERO)=>{
                end?;
                anyhow::bail!("CONNECT-IP closed during probe")
            }
            result=timeout(deadline,checks)=>result.context("end-to-end probe timed out")?,
        }
    }
}

#[test]
fn only_an_unambiguous_active_trace_passes() {
    assert!(active(b"colo=PDX\nwarp=on\n"));
    assert!(active(b"warp=plus\r\n"));
    for data in [
        "warp=off",
        "message=warp=on",
        "warp=on\nwarp=off",
        "<html>warp=on</html>",
        "warp=onfoo",
    ] {
        assert!(!active(data.as_bytes()));
    }
}
