use super::{duration, shutdown, Network};
use anyhow::{ensure, Context, Result};
use clap::Args;
use std::{io::Read, net::SocketAddr, time::Duration};
use tokio::net::TcpListener;
use usque_rs::{
    config::Config,
    l4,
    proxy::{self, Credentials, Dns, Mode, Settings},
    tls,
    transport::L4_SNI,
};

#[derive(Args)]
pub(super) struct ProxyArgs {
    #[command(flatten)]
    net: Network,
    #[arg(short, long, default_value = "127.0.0.1")]
    bind: std::net::IpAddr,
    #[arg(short, long,value_parser=clap::value_parser!(u16).range(1..))]
    port: Option<u16>,
    #[arg(short, long)]
    username: Option<String>,
    /// Prefer --password-file. Command-line passwords are visible in process listings.
    #[arg(
        short = 'w',
        long,
        conflicts_with = "password_file",
        requires = "username"
    )]
    password: Option<String>,
    #[arg(long, requires = "username")]
    password_file: Option<std::path::PathBuf>,
    /// DNS server IP (repeatable).
    #[arg(short = 'd', long, conflicts_with = "system_dns")]
    dns: Vec<std::net::IpAddr>,
    /// Resolve locally. L4 defaults to local DNS and IP tunnel modes to tunneled DNS.
    #[arg(short='l',long,num_args=0..=1,require_equals=true,default_missing_value="true",action=clap::ArgAction::Set)]
    local_dns: Option<bool>,
    /// Use the host resolver, outside the IP tunnel.
    #[arg(long)]
    system_dns: bool,
    #[arg(short='t',long,default_value="2s",value_parser=duration)]
    dns_timeout: Duration,
    #[arg(long,default_value_t=256,value_parser=clap::value_parser!(u16).range(1..))]
    max_connections: u16,
}

fn servers(args: &ProxyArgs) -> Vec<SocketAddr> {
    args.dns.iter().map(|ip| SocketAddr::new(*ip, 53)).collect()
}

fn local(args: &ProxyArgs) -> Result<Dns> {
    if args.dns.is_empty() {
        Ok(Dns::System)
    } else {
        Dns::custom(&servers(args), args.dns_timeout)
    }
}

async fn listen(
    args: ProxyArgs,
    mode: Mode,
    dns: Dns,
    protocol: &str,
) -> Result<(TcpListener, Settings)> {
    let auth = if let Some(user) = args.username {
        let pass = if let Some(path) = args.password_file {
            let mut text = String::new();
            std::fs::File::open(path)
                .context("open password file")?
                .take(258)
                .read_to_string(&mut text)?;
            ensure!(text.len() < 258, "password file too large");
            text.trim_end_matches(['\n', '\r']).to_owned()
        } else {
            args.password
                .context("supply --password-file or --password with --username")?
        };
        Some(Credentials::new(&user, &pass)?)
    } else {
        None
    };
    let (name, default_port) = match mode {
        Mode::Socks => ("SOCKS5", 1080),
        Mode::Http => ("HTTP", 8000),
    };
    let settings = Settings {
        mode,
        dns,
        auth,
        max_connections: usize::from(args.max_connections),
        dns_timeout: args.dns_timeout,
        connect_timeout: args.net.connect_timeout,
        ..Settings::default()
    };
    settings.validate(args.bind)?;
    let listener = TcpListener::bind((args.bind, args.port.unwrap_or(default_port))).await?;
    log::info!(
        "{name} listening on {} ({protocol}, {})",
        listener.local_addr()?,
        settings.dns.description()
    );
    Ok((listener, settings))
}

pub(super) async fn run_proxy(
    cfg: &Config,
    args: ProxyArgs,
    mode: Mode,
    require_pq: bool,
) -> Result<()> {
    let opts = args.net.options(cfg, L4_SNI, require_pq)?;
    let dns = if args.local_dns == Some(false) {
        ensure!(
            args.dns.is_empty() && !args.system_dns,
            "DNS selection conflicts with --local-dns=false"
        );
        Dns::NumericOnly
    } else {
        local(&args)?
    };
    let client = l4::Client::new(tls::prepare_tls_material(cfg)?, opts)?;
    let (listener, settings) = listen(args, mode, dns, "L4 TCP only").await?;
    proxy::serve(listener, client, settings, shutdown()).await
}

#[cfg(feature = "netstack")]
#[derive(Args)]
pub(super) struct IpProxyArgs {
    #[command(flatten)]
    proxy: ProxyArgs,
    #[arg(short = 'F', long)]
    no_tunnel_ipv4: bool,
    #[arg(short = 'S', long)]
    no_tunnel_ipv6: bool,
    /// Userspace TCP uses a fixed MSS. IPv6 requires 1280.
    #[arg(short,long,default_value_t=1280,value_parser=clap::value_parser!(u16).range(576..=1280))]
    mtu: u16,
    #[arg(long)]
    always_reconnect: bool,
    #[arg(short='r',long,default_value="1s",value_parser=duration)]
    reconnect_delay: Duration,
    /// Reopen the tunnel UDP socket on demand after this idle period. Zero disables expiry.
    #[arg(long,default_value="60s",value_parser=duration)]
    udp_timeout: Duration,
    #[arg(long,default_value="30s",value_parser=duration)]
    stats_period: Duration,
    #[arg(long)]
    on_connect: Option<std::path::PathBuf>,
    #[arg(long)]
    on_disconnect: Option<std::path::PathBuf>,
}

#[cfg(feature = "netstack")]
pub(super) async fn run_ip_proxy(
    cfg: &Config,
    args: IpProxyArgs,
    mode: Mode,
    require_pq: bool,
) -> Result<()> {
    use usque_rs::{
        netstack::Stack,
        transport::IP_SNI,
        tunnel::{self, Hooks, TunnelOptions},
    };
    let common = args.proxy;
    let opts = common.net.options(cfg, IP_SNI, require_pq)?;
    let tls = tls::prepare_tls_material(cfg)?;
    let v4 = !args.no_tunnel_ipv4;
    let v6 = !args.no_tunnel_ipv6;
    cfg.validate_addresses(v4, v6)?;
    let mtu = usize::from(args.mtu);
    let (stack, mut dev) = Stack::new(
        v4.then(|| cfg.ipv4.parse()).transpose()?,
        v6.then(|| cfg.ipv6.parse()).transpose()?,
        mtu,
    )?;
    let dns = if common.system_dns || common.local_dns == Some(true) {
        ensure!(
            common.local_dns != Some(false),
            "--local-dns=false conflicts with --system-dns"
        );
        local(&common)?
    } else {
        let mut hosts = servers(&common);
        if hosts.is_empty() {
            if v4 {
                hosts.extend([
                    SocketAddr::from(([9, 9, 9, 9], 53)),
                    SocketAddr::from(([149, 112, 112, 112], 53)),
                ]);
            }
            if v6 {
                hosts.extend([
                    "[2620:fe::fe]:53".parse::<SocketAddr>()?,
                    "[2620:fe::9]:53".parse()?,
                ]);
            }
        }
        ensure!(
            hosts.iter().all(|x| if x.is_ipv4() { v4 } else { v6 }),
            "a DNS server requires a disabled address family"
        );
        Dns::tunnel(stack.clone(), &hosts, common.dns_timeout)?
    };
    let (listener, mut settings) = listen(common, mode, dns, "CONNECT-IP").await?;
    settings.udp_timeout = args.udp_timeout;
    let policy = TunnelOptions {
        mtu,
        ipv4: v4,
        ipv6: v6,
        always_reconnect: args.always_reconnect,
        reconnect_delay: args.reconnect_delay,
        stats_period: args.stats_period,
        hooks: Some(Hooks {
            mode: match mode {
                Mode::Socks => "socks",
                Mode::Http => "http-proxy",
            },
            connect: args.on_connect,
            disconnect: args.on_disconnect,
            interface: String::new(),
            ipv4: cfg.ipv4.clone(),
            ipv6: cfg.ipv6.clone(),
        }),
    };
    tokio::select! {
        result=tunnel::maintain(&mut dev,&tls,&opts,&policy,shutdown())=>result,
        result=proxy::serve(listener,stack,settings,std::future::pending())=>result,
    }
}
