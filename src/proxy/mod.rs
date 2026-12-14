//! SOCKS5 and HTTP/1 listeners for direct HTTP/3 or HTTP/2 streams and userspace IP.
mod accept;
mod backend;
pub use backend::Backend;
use backend::Stream;
mod dns;
mod events;
mod http;
#[cfg(feature = "netstack")]
mod udp;
pub use dns::Dns;
mod socks;
#[cfg(test)]
mod tests;

use anyhow::{ensure, Result};
use boring::sha::sha256;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, task::JoinSet, time::timeout};

#[derive(Clone, Copy)]
pub enum Mode {
    Socks,
    Http,
}

pub struct Credentials {
    username: [u8; 32],
    password: [u8; 32],
}

impl Credentials {
    pub fn new(username: &str, password: &str) -> Result<Self> {
        ensure!(
            (1..=255).contains(&username.len()) && !username.contains(':'),
            "expected a username of 1–255 bytes without a colon"
        );
        ensure!(
            (1..=255).contains(&password.len()),
            "expected a password of 1–255 bytes"
        );
        Ok(Self {
            username: sha256(username.as_bytes()),
            password: sha256(password.as_bytes()),
        })
    }
    fn verify(&self, user: &[u8], password: &[u8]) -> bool {
        (self.username.ct_eq(&sha256(user)) & self.password.ct_eq(&sha256(password))).into()
    }
}

pub struct Settings {
    pub mode: Mode,
    pub auth: Option<Credentials>,
    pub max_connections: usize,
    pub stream_hooks: Option<(crate::hooks::Hooks, SocketAddr)>,
    pub dns: Dns,
    pub udp_timeout: Duration,
    pub dns_timeout: Duration,
    pub connect_timeout: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: Mode::Socks,
            auth: None,
            max_connections: 256,
            stream_hooks: None,
            dns: Dns::System,
            udp_timeout: Duration::from_secs(60),
            dns_timeout: Duration::from_secs(2),
            connect_timeout: Duration::from_secs(15),
        }
    }
}

impl Settings {
    pub fn validate(&self, address: IpAddr) -> Result<()> {
        ensure!(
            address.is_loopback() || self.auth.is_some(),
            "non-loopback listeners require proxy authentication"
        );
        ensure!(
            self.max_connections > 0,
            "connection limit must be positive"
        );
        ensure!(
            !self.dns_timeout.is_zero() && !self.connect_timeout.is_zero(),
            "DNS and connect timeouts must be positive"
        );
        Ok(())
    }
}

#[derive(Clone)]
struct Dialer {
    client: Backend,
    events: Option<events::Queue>,
    cfg: Arc<Settings>,
}

fn invalid_target() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid target")
}

impl Dialer {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        if port == 0 {
            return Err(invalid_target());
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            let addr = SocketAddr::new(ip, port);
            return if self.client.supports(addr) {
                Ok(vec![addr])
            } else {
                Err(io::ErrorKind::NetworkUnreachable.into())
            };
        }
        if host.len() > 254
            || host.strip_suffix('.').unwrap_or(host).split('.').any(|s| {
                s.is_empty()
                    || s.len() > 63
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
        {
            return Err(invalid_target());
        }
        let addresses = timeout(self.cfg.dns_timeout, self.cfg.dns.lookup(host, port)).await??;
        // Keep the resolver's order within each family. A long list of A
        // records must not crowd out the only reachable AAAA record.
        let mut targets = Vec::with_capacity(4);
        let mut candidates = [Vec::new(), Vec::new()];
        for &addr in &addresses {
            let queue = &mut candidates[usize::from(addr.is_ipv6())];
            if queue.len() < 4 && self.client.supports(addr) && !queue.contains(&addr) {
                queue.push(addr);
            }
        }
        for i in 0..4 {
            for family in &candidates {
                if let Some(&addr) = family.get(i) {
                    targets.push(addr);
                    if targets.len() == 4 {
                        return Ok(targets);
                    }
                }
            }
        }
        if targets.is_empty() && !addresses.is_empty() {
            return Err(io::ErrorKind::NetworkUnreachable.into());
        }
        Ok(targets)
    }
    /// Stagger alternate targets, with at most two dials per client. Drop
    /// losing requests before sending data. DNS shares the same deadline.
    async fn dial(&self, host: &str, port: u16) -> io::Result<Stream> {
        let deadline = tokio::time::Instant::now() + self.cfg.connect_timeout;
        tokio::time::timeout_at(deadline, async {
            let addresses = self.resolve(host, port).await?;
            if let [addr]=addresses.as_slice() {
                return self.client.connect(*addr).await;
            }
            let mut err=io::Error::from(io::ErrorKind::NotFound);
            let mut pending = JoinSet::<io::Result<Stream>>::new();
            let mut addresses=addresses.into_iter();
            let mut stagger=Duration::ZERO;
            loop {
                let delay=async{if !stagger.is_zero(){tokio::time::sleep(stagger).await;}};
                tokio::select! {
                    biased;
                    Some(result) = pending.join_next(), if !pending.is_empty() => {
                        match result.map_err(io::Error::other)? {
                            Ok(stream) => return Ok(stream),
                            // All destinations share the same L4 driver.
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Err(e),
                            Err(e) => err = e,
                        }
                        stagger = Duration::ZERO;
                    }
                    () = delay, if addresses.len() != 0 && pending.len() < 2 => {
                        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                        let budget = if addresses.len() > 2 { remaining / 2 } else { remaining };
                        let addr = addresses.next().unwrap();
                        let client = self.client.clone();
                        pending.spawn(async move { timeout(budget, client.connect(addr)).await? });
                        stagger = Duration::from_millis(250).min(remaining / 4);
                    }
                    else => return Err(err),
                }
            }
        }).await?
    }
    async fn connect(&self, host: &str, port: u16) -> io::Result<Stream> {
        let mut selected = self.dial(host, port).await?;
        if let Some(queue) = &self.events {
            selected.observe(queue);
        }
        Ok(selected)
    }
}

pub async fn serve(
    listener: TcpListener,
    client: impl Into<Backend>,
    mut settings: Settings,
    stop: impl std::future::Future<Output = ()>,
) -> Result<()> {
    settings.validate(listener.local_addr()?.ip())?;
    let (events, worker) = match settings.stream_hooks.take() {
        Some((hooks, endpoint)) => {
            let (tx, worker) = events::start(hooks, endpoint, settings.max_connections);
            (Some(tx), Some(worker))
        }
        None => (None, None),
    };
    let cfg = Arc::new(settings);
    let dialer = Dialer {
        client: client.into(),
        events,
        cfg: cfg.clone(),
    };
    let mut gate = accept::Gate::new(
        cfg.max_connections,
        matches!(cfg.mode, Mode::Socks) && dialer.client.supports_udp(),
    );
    let forward = http::forwarder(dialer.clone());
    let mut tasks = JoinSet::new();
    tokio::pin!(stop);
    loop {
        tokio::select! {
            ()=&mut stop=>break,
            r=tasks.join_next(),if !tasks.is_empty()=>{
                match r {
                    Some(Err(e))=>log::warn!("proxy task failed: {e}"),
                    Some(Ok(Err(e)))=>log::debug!("client connection ended: {e}"),
                    _=>{}
                }
            }
            accepted=gate.accept(&listener),if tasks.len()<cfg.max_connections=>{
                let socket=accepted?;
                let dialer = dialer.clone();
                let forward=forward.clone();
                tasks.spawn(async move {
                    match dialer.cfg.mode {
                        Mode::Socks=>socks::handle(socket,dialer).await,
                        Mode::Http=>http::handle(socket,dialer,forward).await,
                    }
                });
            }
        }
    }
    tasks.shutdown().await;
    drop(forward);
    drop(dialer);
    if let Some(worker) = worker {
        if timeout(Duration::from_secs(5), worker).await.is_err() {
            log::warn!("timed out draining L4 hooks");
        }
    }
    Ok(())
}
