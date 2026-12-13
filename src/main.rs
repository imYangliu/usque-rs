#![warn(
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::cargo,
    rust_2018_idioms
)]
#![allow(
    clippy::module_name_repetitions,
    clippy::must_use_candidate,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    // Transitive dependency duplicates we cannot control:
    clippy::multiple_crate_versions,
    clippy::redundant_pub_crate,
    clippy::similar_names,
    clippy::fn_params_excessive_bools,
    clippy::large_futures,
    clippy::items_after_statements,
    clippy::too_many_lines,
    clippy::cargo_common_metadata
)]
//! usque-rs - MASQUE (CONNECT-IP) client for Cloudflare WARP.

#[cfg(target_os = "linux")]
mod tun_device;

#[cfg(any(feature = "l4", target_os = "linux"))]
use anyhow::Context;
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use clap::{Args, Parser, Subcommand};
#[cfg(feature = "registration")]
use std::path::Path;
use std::time::Duration;
use usque_rs::{
    config::Config,
    tls,
    transport::{Options, IP_SNI},
    tunnel::Tunnel,
};

#[cfg(feature = "l4")]
use usque_rs::{
    l4,
    proxy::{self, Credentials, Mode, Settings},
    transport::L4_SNI,
};
#[cfg(feature = "registration")]
use usque_rs::{register, tls::KeyType};

#[derive(Parser)]
#[command(name = "usque-rs", version, about = "Unofficial WARP MASQUE client")]
struct Cli {
    #[arg(short, long, global = true, default_value = "config.json")]
    config: String,
    /// Restrict QUIC to the X25519MLKEM768 hybrid group.
    #[arg(long, global = true)]
    require_pq: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    #[cfg(feature = "registration")]
    /// Register a device after accepting the Cloudflare terms.
    Register {
        #[arg(short, long, default_value = "en_US")]
        locale: String,
        #[arg(short, long, default_value = "PC")]
        model: String,
        #[arg(short, long)]
        name: Option<String>,
        #[arg(long)]
        jwt: Option<String>,
        #[arg(short, long)]
        accept_tos: bool,
        #[arg(long, value_enum, default_value = "secp256r1")]
        key_type: KeyType,
    },
    #[cfg(feature = "registration")]
    /// Refresh an existing device. Its key is reused unless -r is given.
    Enroll {
        #[arg(short, long)]
        name: Option<String>,
        #[arg(short = 'r', long)]
        regen_key: bool,
        #[arg(long, value_enum, requires = "regen_key")]
        key_type: Option<KeyType>,
    },
    /// Export a Go-compatible configuration to a new private file.
    Export {
        #[arg(short, long)]
        output: String,
    },
    /// Check credentials locally or open and verify a CONNECT-IP session.
    Doctor {
        #[command(flatten)]
        net: Network,
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        json: bool,
    },
    /// Create a Linux TUN interface without changing host routes.
    #[command(name = "nativetun")]
    NativeTun(TunArgs),
    #[cfg(feature = "l4")]
    /// TCP-only SOCKS5 via HTTP/3 CONNECT (default port 1080).
    #[command(name = "l4-socks")]
    L4Socks(ProxyArgs),
    #[cfg(feature = "l4")]
    /// HTTP and HTTPS proxy via HTTP/3 CONNECT (default port 8000).
    #[command(name = "l4-http-proxy")]
    L4HttpProxy(ProxyArgs),
    /// Print the client version.
    Version,
}

fn duration(s: &str) -> Result<Duration, String> {
    let d = if let Ok(seconds) = s.parse::<u64>() {
        Duration::from_secs(seconds)
    } else {
        humantime::parse_duration(s).map_err(|e| e.to_string())?
    };
    if d > Duration::from_secs(86400 * 30) {
        return Err("duration exceeds 30 days".into());
    }
    Ok(d)
}

#[derive(Args)]
struct Network {
    #[arg(short='P',long,default_value_t=443,value_parser=clap::value_parser!(u16).range(1..))]
    connect_port: u16,
    /// Use IPv6 for the outer QUIC connection.
    #[arg(short = '6', long)]
    ipv6: bool,
    #[arg(short, long)]
    sni_address: Option<String>,
    /// Idle period before sending QUIC PING. Zero disables keepalive.
    #[arg(short,long,default_value="30s",value_parser=duration)]
    keepalive_period: Duration,
    #[arg(long,default_value="90s",value_parser=duration)]
    idle_timeout: Duration,
    #[arg(long,default_value="15s",value_parser=duration)]
    connect_timeout: Duration,
    /// Maximum UDP payload to probe. Go's -i is a compatibility alias for this cap.
    #[arg(short='i',long,visible_alias="initial-packet-size",default_value_t=1452,value_parser=clap::value_parser!(u16).range(1350..=16383))]
    max_udp_payload: u16,
    /// Use a fixed UDP payload limit.
    #[arg(long)]
    no_pmtud: bool,
}

impl Network {
    fn options(&self, cfg: &Config, sni: &str, require_pq: bool) -> Result<Options> {
        let opts = Options {
            endpoint: cfg.endpoint(self.ipv6, self.connect_port)?,
            sni: self.sni_address.as_deref().unwrap_or(sni).to_owned(),
            keepalive: self.keepalive_period,
            idle_timeout: self.idle_timeout,
            connect_timeout: self.connect_timeout,
            max_udp_payload: usize::from(self.max_udp_payload),
            discover_pmtu: !self.no_pmtud,
            require_pq,
        };
        opts.validate()?;
        Ok(opts)
    }
}

#[cfg(feature = "l4")]
#[derive(Args)]
struct ProxyArgs {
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
    /// Local DNS resolver IP. Repeat for multiple servers, or omit for system DNS.
    #[arg(short = 'd', long, conflicts_with = "system_dns")]
    dns: Vec<std::net::IpAddr>,
    /// Use --local-dns=false to accept only numeric targets.
    #[arg(short='l',long,num_args=0..=1,require_equals=true,default_missing_value="true",default_value="true",action=clap::ArgAction::Set)]
    local_dns: bool,
    /// Resolve names locally via the system resolver (default).
    #[arg(long)]
    system_dns: bool,
    #[arg(short='t',long,default_value="2s",value_parser=duration)]
    dns_timeout: Duration,
    #[arg(long,default_value_t=256,value_parser=clap::value_parser!(u16).range(1..))]
    max_connections: u16,
}

#[cfg(feature = "l4")]
async fn run_proxy(cfg: &Config, args: ProxyArgs, mode: Mode, require_pq: bool) -> Result<()> {
    use std::io::Read;
    let opts = args.net.options(cfg, L4_SNI, require_pq)?;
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
    let dns = if !args.local_dns {
        ensure!(
            args.dns.is_empty() && !args.system_dns,
            "DNS selection conflicts with --local-dns=false"
        );
        proxy::Dns::NumericOnly
    } else if args.dns.is_empty() {
        proxy::Dns::System
    } else {
        let servers: Vec<_> = args
            .dns
            .into_iter()
            .map(|ip| std::net::SocketAddr::new(ip, 53))
            .collect();
        proxy::Dns::custom(&servers, args.dns_timeout)?
    };
    let settings = Settings {
        mode,
        dns,
        auth,
        max_connections: usize::from(args.max_connections),
        dns_timeout: args.dns_timeout,
        connect_timeout: opts.connect_timeout,
    };
    settings.validate(args.bind)?;
    let client = l4::Client::new(tls::prepare_tls_material(cfg)?, opts)?;
    let listener =
        tokio::net::TcpListener::bind((args.bind, args.port.unwrap_or(default_port))).await?;
    log::info!(
        "L4 {name} listening on {} (TCP only, {})",
        listener.local_addr()?,
        settings.dns.description()
    );
    proxy::serve(listener, client, settings, shutdown()).await
}

#[derive(Args)]
#[allow(clippy::struct_excessive_bools)]
struct TunArgs {
    #[command(flatten)]
    net: Network,
    #[arg(short = 'F', long)]
    no_tunnel_ipv4: bool,
    #[arg(short = 'S', long)]
    no_tunnel_ipv6: bool,
    #[arg(short,long,default_value_t=1280,value_parser=clap::value_parser!(u16).range(68..))]
    mtu: u16,
    /// Leave link state, addresses and MTU to the operator.
    #[arg(short = 'I', long)]
    no_iproute2: bool,
    #[arg(short = 'n', long)]
    interface_name: Option<String>,
    /// Connect immediately and keep retrying even without TUN traffic.
    #[arg(long)]
    always_reconnect: bool,
    #[arg(short='r',long,default_value="1s",value_parser=duration)]
    reconnect_delay: Duration,
    /// Interval between counters, zero to disable periodic reports.
    #[arg(long,default_value="30s",value_parser=duration)]
    stats_period: Duration,
    #[arg(long)]
    persist: bool,
    #[arg(long)]
    on_connect: Option<std::path::PathBuf>,
    #[arg(long)]
    on_disconnect: Option<std::path::PathBuf>,
}

#[cfg(feature = "registration")]
fn confirm(question: &str) -> Result<bool> {
    eprint!("{question} [y/N] ");
    let mut response = String::new();
    std::io::stdin().read_line(&mut response)?;
    Ok(response.trim().eq_ignore_ascii_case("y"))
}

async fn diagnose(
    path: &str,
    net: &Network,
    offline: bool,
    require_pq: bool,
) -> Result<serde_json::Value> {
    let cfg = Config::load(path)?;
    cfg.validate_addresses(true, true)?;
    let opts = net.options(&cfg, IP_SNI, require_pq)?;
    let tls = tls::prepare_tls_material(&cfg)?;
    let mut result = serde_json::json!({"ok":true,"configuration":"ok","device_key":format!("{:?}",tls.key_type()?),"offline":offline});
    if !offline {
        let mut tunnel = Tunnel::connect(&tls, &opts, true).await?;
        result["key_exchange"] = tunnel.key_exchange().into();
        result["pin_verified"] = true.into();
        result["handshake_ms"] = (tunnel.handshake_time().as_millis() as u64).into();
        result["connect_ip"] = "ok".into();
        result["udp_pmtu"] = tunnel.path_mtu().into();
        result["max_ip_datagram"] = tunnel.ip_limit()?.into();
        tunnel.close().await;
    }
    Ok(result)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();
    let path = &cli.config;
    match cli.command {
        Commands::Version => println!("usque-rs {}", env!("CARGO_PKG_VERSION")),
        #[cfg(feature = "registration")]
        Commands::Register {
            locale,
            model,
            name,
            jwt,
            accept_tos,
            key_type,
        } => {
            if Path::new(path).try_exists()? && !confirm("Overwrite the existing configuration?")? {
                return Ok(());
            }
            if !accept_tos
                && !confirm("Accept https://www.cloudflare.com/application/terms/ to register?")?
            {
                anyhow::bail!("terms not accepted");
            }
            let key = key_type.generate()?;
            let account = register::register(&model, &locale, jwt.as_deref()).await?;
            let enrolled = register::enroll_key(
                &account.id,
                &account.token,
                &key.public_key_to_der()?,
                name.as_deref(),
            )
            .await?;
            let cfg = Config::from_account_data(
                &enrolled,
                &account.token,
                &key.ec_key()?.private_key_to_der()?,
            )?;
            tls::prepare_tls_material(&cfg)?;
            cfg.save(path)?;
            log::info!("saved device configuration to {path}");
        }
        #[cfg(feature = "registration")]
        Commands::Enroll {
            name,
            regen_key,
            key_type,
        } => {
            let mut old = Config::load(path)?;
            let key = if regen_key {
                key_type.unwrap_or(KeyType::P256).generate()?
            } else {
                tls::device_key(&old)?
            };
            let der = key.ec_key()?.private_key_to_der()?;
            let recovery = format!("{path}.pending");
            if regen_key {
                old.private_key = STANDARD.encode(&der);
                old.save_new(&recovery)?;
                log::info!("saved private recovery configuration to {recovery} pending successful enrollment");
            }
            let data = register::enroll_key(
                &old.id,
                &old.access_token,
                &key.public_key_to_der()?,
                name.as_deref(),
            )
            .await?;
            let mut cfg = Config::from_account_data(&data, &old.access_token, &der)?;
            cfg.extra = old.extra;
            if cfg.license.is_empty() {
                cfg.license = old.license;
            }
            tls::prepare_tls_material(&cfg)?;
            cfg.save(path)?;
            if regen_key {
                std::fs::remove_file(&recovery)?;
            }
            log::info!("refreshed {path}");
        }
        Commands::Export { output } => {
            let mut cfg = Config::load(path)?;
            let key = tls::device_key(&cfg)?;
            cfg.private_key = STANDARD.encode(key.ec_key()?.private_key_to_der()?);
            cfg.save_new(&output)?;
        }
        Commands::Doctor { net, offline, json } => {
            let report = diagnose(path, &net, offline, cli.require_pq).await;
            if let Err(e) = &report {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({"ok":false,"error":e.to_string(),"offline":offline})
                    );
                }
            }
            let result = report?;
            if json {
                println!("{result}");
            } else if let Some(fields) = result.as_object() {
                for (k, v) in fields {
                    println!(
                        "{k:22} {}",
                        v.as_str().map_or_else(|| v.to_string(), str::to_owned)
                    );
                }
            }
        }
        #[cfg(feature = "l4")]
        Commands::L4Socks(args) => {
            run_proxy(&Config::load(path)?, args, Mode::Socks, cli.require_pq).await?;
        }
        #[cfg(feature = "l4")]
        Commands::L4HttpProxy(args) => {
            run_proxy(&Config::load(path)?, args, Mode::Http, cli.require_pq).await?;
        }
        Commands::NativeTun(args) => {
            let cfg = Config::load(path)?;
            let opts = args.net.options(&cfg, IP_SNI, cli.require_pq)?;
            cfg.validate_addresses(!args.no_tunnel_ipv4, !args.no_tunnel_ipv6)?;
            ensure!(
                args.no_tunnel_ipv6 || args.mtu >= 1280,
                "IPv6 requires MTU >= 1280"
            );
            ensure!(
                !args.no_tunnel_ipv4 || !args.no_tunnel_ipv6,
                "both IP families disabled"
            );
            #[cfg(target_os = "linux")]
            run_tun(&cfg, opts, args).await?;
            #[cfg(not(target_os = "linux"))]
            {
                let _ = opts;
                anyhow::bail!("nativetun requires Linux");
            }
        }
    }
    Ok(())
}

#[cfg(all(unix, any(feature = "l4", target_os = "linux")))]
async fn shutdown() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).expect("register SIGTERM");
    tokio::select! {
        _=term.recv()=>{},
        _=tokio::signal::ctrl_c()=>{},
    }
}
#[cfg(all(not(unix), feature = "l4"))]
async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(target_os = "linux")]
async fn run_tun(cfg: &Config, opts: Options, args: TunArgs) -> Result<()> {
    use tun::AbstractDevice;
    use usque_rs::tunnel::{self, Hooks, TunnelOptions};
    let tls = tls::prepare_tls_material(cfg)?;
    let settings = tun_device::TunConfig {
        mtu: u32::from(args.mtu),
        name: args.interface_name,
        ipv4: (!args.no_tunnel_ipv4).then(|| cfg.ipv4.clone()),
        ipv6: (!args.no_tunnel_ipv6).then(|| cfg.ipv6.clone()),
    };
    let mut dev = tun_device::create_tun(&settings)?;
    let interface = dev.tun_name().context("get TUN name")?;
    if !args.no_iproute2 {
        tun_device::configure_tun(&settings, &dev).await?;
    }
    if args.persist {
        dev.persist()?;
    }
    let mut device = tun::AsyncDevice::new(dev)?;
    let policy = TunnelOptions {
        mtu: usize::from(args.mtu),
        ipv4: !args.no_tunnel_ipv4,
        ipv6: !args.no_tunnel_ipv6,
        always_reconnect: args.always_reconnect,
        reconnect_delay: args.reconnect_delay,
        stats_period: args.stats_period,
        hooks: Some(Hooks {
            connect: args.on_connect,
            disconnect: args.on_disconnect,
            interface,
            ipv4: cfg.ipv4.clone(),
            ipv6: cfg.ipv6.clone(),
        }),
    };
    tunnel::maintain(&mut device, &tls, &opts, &policy, shutdown()).await
}
