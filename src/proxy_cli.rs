use super::{duration, shutdown, Network};
use anyhow::{ensure, Context, Result};
use clap::Args;
use std::{net::SocketAddr, time::Duration};
use tokio::net::TcpListener;
use usque_rs::{
    config::Config,
    l4,
    proxy::{self, Credentials, Dns, Mode, Settings},
    tls,
    transport::L4_SNI,
};

#[derive(Args)]
struct ProxyArgs {
    #[command(flatten)]
    net: Network,
    #[arg(short, long, default_value = "127.0.0.1")]
    bind: std::net::IpAddr,
    /// Listener port. Use 0 to let the OS assign an available port.
    #[arg(short, long)]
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
    /// DNS server IP (repeatable). Defaults to Quad9.
    #[arg(short = 'd', long, conflicts_with = "system_dns")]
    dns: Vec<std::net::IpAddr>,
    /// Resolve locally. L4 defaults to local DNS and IP tunnel modes to tunneled DNS.
    #[arg(short='l',long,num_args=0..=1,require_equals=true,default_missing_value="true",action=clap::ArgAction::Set)]
    local_dns: Option<bool>,
    /// Use the host resolver. Also supply -l in userspace IP modes.
    #[arg(long)]
    system_dns: bool,
    #[arg(short='t',long,default_value="2s",value_parser=duration)]
    dns_timeout: Duration,
    #[arg(long,default_value_t=256,value_parser=clap::value_parser!(u16).range(1..))]
    max_connections: u16,
}

fn servers(args: &ProxyArgs, v4: bool, v6: bool) -> Result<Vec<SocketAddr>> {
    if !args.dns.is_empty() {
        return Ok(args.dns.iter().map(|ip| SocketAddr::new(*ip, 53)).collect());
    }
    let mut defaults = Vec::new();
    if v4 {
        defaults.extend([
            SocketAddr::from(([9, 9, 9, 9], 53)),
            SocketAddr::from(([149, 112, 112, 112], 53)),
        ]);
    }
    if v6 {
        defaults.extend([
            "[2620:fe::fe]:53".parse::<SocketAddr>()?,
            "[2620:fe::9]:53".parse()?,
        ]);
    }
    Ok(defaults)
}

fn local(args: &ProxyArgs) -> Result<Dns> {
    if args.system_dns {
        Ok(Dns::System)
    } else {
        Dns::custom(&servers(args, true, true)?, args.dns_timeout)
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
            super::read_secret(&path, 255).context("read password file")?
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
    let transport = if args.net.http2 { "HTTP/2" } else { "HTTP/3" };
    log::info!(
        "{name} listening on {} ({protocol} over {transport}, {})",
        listener.local_addr()?,
        settings.dns.description()
    );
    Ok((listener, settings))
}

#[derive(Args)]
pub(super) struct L4Args {
    #[command(flatten)]
    proxy: ProxyArgs,
    #[command(flatten)]
    hooks: super::HookArgs,
}

pub(super) async fn run_proxy(
    cfg: &Config,
    input: L4Args,
    mode: Mode,
    require_pq: bool,
) -> Result<()> {
    let args = input.proxy;
    let opts = args.net.options(cfg, L4_SNI, require_pq)?;
    let label = match mode {
        Mode::Http => "l4-http-proxy",
        Mode::Socks => "l4-socks",
    };
    let hooks = input
        .hooks
        .build(cfg, label, String::new(), true, true)
        .map(|h| (h, opts.endpoint));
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
    let (listener, mut settings) = listen(args, mode, dns, "L4 TCP only").await?;
    settings.stream_hooks = hooks;
    proxy::serve(listener, client, settings, shutdown()).await
}

#[cfg(feature = "netstack")]
#[derive(Args)]
pub(super) struct IpProxyArgs {
    #[command(flatten)]
    proxy: ProxyArgs,
    #[command(flatten)]
    tunnel: super::TunnelArgs,
    /// Userspace TCP uses a fixed MSS. IPv6 requires 1280.
    #[arg(short,long,default_value_t=1280,value_parser=clap::value_parser!(u16).range(576..=1280))]
    mtu: u16,
    /// Per-connection userspace TCP buffer sizes.
    #[arg(long, value_enum, default_value = "standard")]
    tcp_buffers: usque_rs::netstack::TcpBuffers,
    /// Reopen the tunnel UDP socket on demand after this idle period. Zero disables expiry.
    #[arg(long,default_value="60s",value_parser=duration)]
    udp_timeout: Duration,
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
        tunnel::{self, IpLink},
    };
    let common = args.proxy;
    let opts = common.net.options(cfg, IP_SNI, require_pq)?;
    let tls = tls::prepare_tls_material(cfg)?;
    let v4 = !args.tunnel.no_tunnel_ipv4;
    let v6 = !args.tunnel.no_tunnel_ipv6;
    cfg.validate_addresses(v4, v6)?;
    let mtu = usize::from(args.mtu);
    let link = IpLink::userspace(mtu, v4, v6)?;
    let (stack, mut dev) = Stack::with_tcp_buffers(
        v4.then(|| cfg.ipv4.parse()).transpose()?,
        v6.then(|| cfg.ipv6.parse()).transpose()?,
        mtu,
        args.tcp_buffers,
    )?;
    let dns = if common.system_dns || common.local_dns == Some(true) {
        ensure!(
            common.local_dns == Some(true),
            "add -l to use --system-dns outside the IP tunnel"
        );
        local(&common)?
    } else {
        let hosts = servers(&common, v4, v6)?;
        ensure!(
            hosts.iter().all(|x| if x.is_ipv4() { v4 } else { v6 }),
            "a DNS server requires a disabled address family"
        );
        Dns::tunnel(stack.clone(), &hosts, common.dns_timeout)?
    };
    let (listener, mut settings) = listen(common, mode, dns, "CONNECT-IP").await?;
    settings.udp_timeout = args.udp_timeout;
    let name = match mode {
        Mode::Socks => "socks",
        Mode::Http => "http-proxy",
    };
    let policy = args.tunnel.policy(link, cfg, name, String::new());
    let counters = async {
        if policy.stats_period.is_zero() {
            return std::future::pending::<()>().await;
        }
        loop {
            tokio::time::sleep(policy.stats_period).await;
            stack.report();
        }
    };
    let result = tokio::select! {
        result=tunnel::maintain_userspace(&mut dev,&tls,&opts,&policy,shutdown())=>result,
        result=proxy::serve(listener,stack.clone(),settings,std::future::pending())=>result,
        ()=counters=>unreachable!(),
    };
    stack.report();
    result
}
