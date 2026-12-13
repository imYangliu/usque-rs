//! Name resolution for CONNECT targets. A configured resolver never falls
//! back to system DNS. Numeric-only mode makes local lookups impossible.
use anyhow::{ensure, Result};
use hickory_resolver::{
    config::{LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig},
    net::runtime::{RuntimeProvider, TokioRuntimeProvider},
    Resolver, TokioResolver,
};
use std::{io, net::SocketAddr, time::Duration};

#[derive(Default)]
pub enum Dns {
    #[default]
    System,
    Servers(Box<TokioResolver>),
    #[cfg(feature = "netstack")]
    Tunnel(Box<Resolver<crate::netstack::TunnelRuntime>>),
    NumericOnly,
}

impl Dns {
    pub fn custom(servers: &[SocketAddr], deadline: Duration) -> Result<Self> {
        Ok(Self::Servers(Box::new(Self::build(
            TokioRuntimeProvider::default(),
            servers,
            deadline,
        )?)))
    }

    #[cfg(feature = "netstack")]
    pub fn tunnel(
        stack: crate::netstack::Stack,
        servers: &[SocketAddr],
        deadline: Duration,
    ) -> Result<Self> {
        Ok(Self::Tunnel(Box::new(Self::build(
            crate::netstack::TunnelRuntime::new(stack),
            servers,
            deadline,
        )?)))
    }

    fn build<P: RuntimeProvider>(
        provider: P,
        servers: &[SocketAddr],
        deadline: Duration,
    ) -> Result<Resolver<P>> {
        ensure!(
            !servers.is_empty() && servers.iter().all(|s| s.port() != 0),
            "expected valid DNS servers"
        );
        let config = ResolverConfig::from_name_servers(
            servers
                .iter()
                .map(|server| {
                    let mut config = NameServerConfig::udp_and_tcp(server.ip());
                    for connection in &mut config.connections {
                        connection.port = server.port();
                    }
                    config
                })
                .collect(),
        );
        let mut builder = Resolver::builder_with_config(config, provider);
        let opts = builder.options_mut();
        opts.timeout = deadline;
        opts.use_hosts_file = ResolveHosts::Never;
        opts.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        opts.cache_size = 128;
        opts.attempts = 1;
        Ok(builder.build()?)
    }

    pub fn description(&self) -> &'static str {
        match self {
            Self::System => "local system DNS",
            Self::Servers(_) => "custom local DNS",
            #[cfg(feature = "netstack")]
            Self::Tunnel(_) => "tunneled DNS",
            Self::NumericOnly => "numeric targets only",
        }
    }

    pub(crate) async fn lookup(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        match self {
            Self::NumericOnly => Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            Self::System => Ok(tokio::net::lookup_host((host, port)).await?.collect()),
            Self::Servers(resolver) => lookup(resolver, host, port).await,
            #[cfg(feature = "netstack")]
            Self::Tunnel(resolver) => lookup(resolver, host, port).await,
        }
    }
}

async fn lookup<P: RuntimeProvider>(
    resolver: &Resolver<P>,
    host: &str,
    port: u16,
) -> io::Result<Vec<SocketAddr>> {
    Ok(resolver
        .lookup_ip(host)
        .await
        .map_err(io::Error::other)?
        .iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

#[cfg(test)]
#[tokio::test]
async fn custom_resolver_uses_only_its_configured_loopback_peer() -> Result<()> {
    use tokio::net::UdpSocket;
    let server = UdpSocket::bind("127.0.0.1:0").await?;
    let dns = Dns::custom(&[server.local_addr()?], Duration::from_secs(1))?;
    let echo = tokio::spawn(async move {
        let mut buffer = [0; 1500];
        for _ in 0..2 {
            let (n, addr) = server.recv_from(&mut buffer).await?;
            let end = 12 + buffer[12..n].iter().position(|&b| b == 0).unwrap() + 5;
            let mut reply = buffer[..end].to_vec();
            let a = &reply[end - 4..end - 2] == b"\x00\x01";
            reply[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, u8::from(a), 0, 0, 0, 0]);
            if a {
                reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 33]);
            }
            server.send_to(&reply, addr).await?;
        }
        anyhow::Ok(())
    });
    let ips = dns.lookup("example.org.", 8443).await?;
    assert_eq!(ips, ["192.0.2.33:8443".parse()?]);
    tokio::time::timeout(Duration::from_secs(2), echo).await???;
    assert!(Dns::NumericOnly.lookup("example.org.", 443).await.is_err());
    Ok(())
}
