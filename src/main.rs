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

#[cfg(feature = "registration")]
mod account_cli;
#[cfg(target_os = "linux")]
mod tun_device;

#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD, Engine};
use clap::{Args, Parser, Subcommand};
#[cfg(feature = "registration")]
use std::path::Path;
use std::time::Duration;
use usque_rs::{
    config::Config,
    tls,
    transport::{CongestionControl, Options, Transport, IP_SNI},
    tunnel::{IpLink, Tunnel},
};

#[cfg(feature = "l4")]
mod proxy_cli;
#[cfg(feature = "l4")]
use proxy_cli::{run_proxy, L4Args};
#[cfg(feature = "l4")]
use usque_rs::proxy::Mode;
#[cfg(feature = "registration")]
use usque_rs::{register, tls::KeyType};

#[derive(Parser)]
#[command(name = "usque-rs", version, about = "Unofficial WARP MASQUE client")]
struct Cli {
    #[arg(short, long, global = true, default_value = "config.json")]
    config: String,
    /// Restrict outer TLS to the X25519MLKEM768 hybrid group.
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
        /// Prefer --jwt-file to keep the assertion out of the command line.
        #[arg(long, conflicts_with = "jwt_file")]
        jwt: Option<String>,
        #[arg(long)]
        jwt_file: Option<std::path::PathBuf>,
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
        /// Retry enrollment with credentials from CONFIG.pending, without registering again.
        #[arg(long, conflicts_with = "regen_key")]
        resume: bool,
        #[arg(long, value_enum, requires = "regen_key")]
        key_type: Option<KeyType>,
    },
    #[cfg(feature = "registration")]
    /// Inspect a WARP account or manage its license.
    #[command(subcommand)]
    Account(account_cli::AccountCommand),
    /// Export a Go-compatible configuration to a new private file.
    Export {
        #[arg(short, long)]
        output: String,
    },
    /// Check credentials locally or open and verify a CONNECT-IP session.
    Doctor(DoctorArgs),
    /// Create a Linux TUN interface without changing host routes.
    #[command(name = "nativetun")]
    NativeTun(TunArgs),
    #[cfg(feature = "l4")]
    /// TCP-only SOCKS5 via HTTP/3 or HTTP/2 CONNECT (default port 1080).
    #[command(name = "l4-socks")]
    L4Socks(L4Args),
    #[cfg(feature = "l4")]
    /// HTTP and HTTPS proxy via HTTP/3 or HTTP/2 CONNECT (default port 8000).
    #[command(name = "l4-http-proxy")]
    L4HttpProxy(L4Args),
    #[cfg(feature = "netstack")]
    /// SOCKS5 TCP and UDP over a userspace IP tunnel (default port 1080).
    Socks(proxy_cli::IpProxyArgs),
    #[cfg(feature = "netstack")]
    /// HTTP and HTTPS over a userspace IP tunnel (default port 8000).
    HttpProxy(proxy_cli::IpProxyArgs),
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

fn payload_cap(s: &str) -> Result<u16, String> {
    match s.parse::<u16>() {
        Ok(0) => Ok(1452),
        Ok(cap @ 1350..=16383) => Ok(cap),
        _ => Err("expected 0 (automatic) or a UDP payload size of 1350–16383".into()),
    }
}

#[derive(Args)]
struct Network {
    #[arg(short='P',long,default_value_t=443,value_parser=clap::value_parser!(u16).range(1..))]
    connect_port: u16,
    /// Use HTTP/2 over TLS/TCP instead of HTTP/3 over QUIC.
    #[arg(long)]
    http2: bool,
    /// Use IPv6 for the outer connection.
    #[arg(short = '6', long)]
    ipv6: bool,
    #[arg(short, long)]
    sni_address: Option<String>,
    /// Idle period before sending PING. Zero disables keepalive.
    #[arg(short,long,default_value="30s",value_parser=duration)]
    keepalive_period: Duration,
    #[arg(long,default_value="90s",value_parser=duration)]
    idle_timeout: Duration,
    #[arg(long,default_value="15s",value_parser=duration)]
    connect_timeout: Duration,
    /// HTTP/3 only. Maximum UDP payload to probe, 0 selects 1452. Go's -i sets this cap here.
    #[arg(short='i',long,visible_alias="initial-packet-size",default_value_t=1452,value_parser=payload_cap)]
    max_udp_payload: u16,
    /// HTTP/3 only. Use a fixed UDP payload limit.
    #[arg(long)]
    no_pmtud: bool,
    /// HTTP/3 only. QUIC congestion controller. BBR2 uses paced UDP transmission.
    #[arg(long, value_enum, default_value = "cubic")]
    congestion_control: CongestionControl,
}

impl Network {
    const fn transport(&self) -> Transport {
        if self.http2 {
            Transport::Http2
        } else {
            Transport::Http3
        }
    }

    fn options(&self, cfg: &Config, sni: &str, require_pq: bool) -> Result<Options> {
        let opts = Options {
            transport: self.transport(),
            endpoint: if self.http2 {
                let endpoint = cfg.h2_endpoint(self.ipv6, self.connect_port)?;
                log::info!("HTTP/2 selected, TCP endpoint {endpoint}");
                endpoint
            } else {
                cfg.endpoint(self.ipv6, self.connect_port)?
            },
            sni: self.sni_address.as_deref().unwrap_or(sni).to_owned(),
            keepalive: self.keepalive_period,
            idle_timeout: self.idle_timeout,
            connect_timeout: self.connect_timeout,
            max_udp_payload: usize::from(self.max_udp_payload),
            discover_pmtu: !self.no_pmtud,
            congestion_control: self.congestion_control,
            require_pq,
        };
        opts.validate()?;
        Ok(opts)
    }
}

#[derive(Args)]
#[allow(clippy::struct_excessive_bools)]
struct TunArgs {
    #[command(flatten)]
    net: Network,
    #[command(flatten)]
    tunnel: TunnelArgs,
    #[arg(short,long,default_value_t=1280,value_parser=clap::value_parser!(u16).range(68..))]
    mtu: u16,
    /// Leave link state, addresses and MTU to the operator.
    #[arg(short = 'I', long)]
    no_iproute2: bool,
    #[arg(short = 'n', long)]
    interface_name: Option<String>,
    #[arg(long)]
    persist: bool,
}

#[derive(Args)]
struct TunnelArgs {
    #[arg(short = 'F', long)]
    no_tunnel_ipv4: bool,
    #[arg(short = 'S', long)]
    no_tunnel_ipv6: bool,
    /// Connect immediately and keep retrying even without TUN traffic.
    #[arg(long)]
    always_reconnect: bool,
    #[arg(short='r',long,default_value="1s",value_parser=duration)]
    reconnect_delay: Duration,
    /// Interval between counters, zero to disable periodic reports.
    #[arg(long,default_value="30s",value_parser=duration)]
    stats_period: Duration,
    #[command(flatten)]
    hooks: HookArgs,
}

#[derive(Args)]
struct HookArgs {
    /// Run this executable on a successful connection, without a shell.
    #[arg(long)]
    on_connect: Option<std::path::PathBuf>,
    /// Run this executable when a connected session or L4 stream closes.
    #[arg(long)]
    on_disconnect: Option<std::path::PathBuf>,
}

#[cfg(any(target_os = "linux", feature = "l4"))]
impl HookArgs {
    fn build(
        self,
        cfg: &Config,
        mode: &'static str,
        interface: String,
        ipv4: bool,
        ipv6: bool,
    ) -> Option<usque_rs::hooks::Hooks> {
        if self.on_connect.is_none() && self.on_disconnect.is_none() {
            return None;
        }
        Some(usque_rs::hooks::Hooks {
            mode,
            interface,
            connect: self.on_connect,
            disconnect: self.on_disconnect,
            ipv4: if ipv4 {
                cfg.ipv4.clone()
            } else {
                String::new()
            },
            ipv6: if ipv6 {
                cfg.ipv6.clone()
            } else {
                String::new()
            },
        })
    }
}

#[cfg(any(target_os = "linux", feature = "netstack"))]
impl TunnelArgs {
    fn policy(
        self,
        link: IpLink,
        cfg: &Config,
        mode: &'static str,
        interface: String,
    ) -> usque_rs::tunnel::TunnelOptions {
        use usque_rs::tunnel::TunnelOptions;
        TunnelOptions {
            link,
            always_reconnect: self.always_reconnect,
            reconnect_delay: self.reconnect_delay,
            stats_period: self.stats_period,
            hooks: self.hooks.build(
                cfg,
                mode,
                interface,
                !self.no_tunnel_ipv4,
                !self.no_tunnel_ipv6,
            ),
        }
    }
}

#[cfg(any(feature = "registration", feature = "l4"))]
fn read_secret(path: &std::path::Path, limit: usize) -> Result<String> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path)?
        .take(limit as u64 + 3)
        .read_to_string(&mut text)?;
    anyhow::ensure!(text.len() <= limit + 2, "secret file too large");
    let text = text.strip_suffix('\n').unwrap_or(&text);
    let text = text.strip_suffix('\r').unwrap_or(text);
    anyhow::ensure!(
        !text.is_empty() && text.len() <= limit && !text.contains(['\n', '\r', '\0']),
        "expected one non-empty line in the secret file"
    );
    Ok(text.to_owned())
}

#[cfg(feature = "registration")]
fn confirm(question: &str) -> Result<bool> {
    eprint!("{question} [y/N] ");
    let mut response = String::new();
    std::io::stdin().read_line(&mut response)?;
    Ok(response.trim().eq_ignore_ascii_case("y"))
}

#[derive(Args)]
struct DoctorArgs {
    #[command(flatten)]
    net: Network,
    #[arg(long)]
    offline: bool,
    #[arg(long)]
    json: bool,
    #[cfg(feature = "netstack")]
    /// Resolve www.cloudflare.com through the tunnel and check both HTTPS exits.
    #[arg(long, conflicts_with = "offline")]
    probe: bool,
}

async fn diagnose(path: &str, args: &DoctorArgs, require_pq: bool) -> Result<serde_json::Value> {
    let net = &args.net;
    let offline = args.offline;
    let cfg = Config::load(path)?;
    cfg.validate_addresses(true, true)?;
    let opts = net.options(&cfg, IP_SNI, require_pq)?;
    let tls = tls::prepare_tls_material(&cfg)?;
    let mut result = serde_json::json!({"ok":true,"transport":opts.transport,"configuration":"ok","device_key":format!("{:?}",tls.key_type()?),"offline":offline});
    if !offline {
        let mut tunnel = Tunnel::connect(&tls, &opts, IpLink::default()).await?;
        result["key_exchange"] = tunnel.key_exchange().into();
        result["pin_verified"] = true.into();
        result["handshake_ms"] = (tunnel.handshake_time().as_millis() as u64).into();
        result["connect_ip"] = "ok".into();
        result["udp_pmtu"] = tunnel.path_mtu().into();
        result["max_ip_datagram"] = tunnel.ip_limit()?.into();
        #[cfg(feature = "netstack")]
        if args.probe {
            let report = tunnel.probe(&cfg, opts.connect_timeout).await;
            tunnel.close().await;
            if let serde_json::Value::Object(fields) = serde_json::to_value(report?)? {
                for (key, value) in fields {
                    result[key] = value;
                }
            }
            return Ok(result);
        }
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
            jwt_file,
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
            let assertion = if let Some(file) = jwt_file {
                Some(read_secret(&file, 16384)?)
            } else {
                jwt
            };
            let device = register::NewDevice {
                model: &model,
                locale: &locale,
                jwt: assertion.as_deref(),
                key_type,
                name: name.as_deref(),
            };
            register::Api::new()?.create(path, device).await?;
            log::info!("saved device configuration to {path}");
        }
        #[cfg(feature = "registration")]
        Commands::Enroll {
            name,
            regen_key,
            resume,
            key_type,
        } => {
            use register::Enrollment;
            let action = if resume {
                Enrollment::Resume
            } else if regen_key {
                Enrollment::Rotate(key_type.unwrap_or(KeyType::P256))
            } else {
                Enrollment::Refresh
            };
            register::Api::new()?
                .enroll(path, action, name.as_deref())
                .await?;
            log::info!("refreshed {path}");
        }
        #[cfg(feature = "registration")]
        Commands::Account(command) => command.run(path).await?,
        Commands::Export { output } => {
            let mut cfg = Config::load(path)?;
            let key = tls::device_key(&cfg)?;
            cfg.private_key = STANDARD.encode(key.ec_key()?.private_key_to_der()?);
            cfg.save_new(&output)?;
        }
        Commands::Doctor(args) => {
            let json = args.json;
            let offline = args.offline;
            let report = diagnose(path, &args, cli.require_pq).await;
            if let Err(e) = &report {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({"ok":false,"transport":args.net.transport(),"error":e.to_string(),"offline":offline})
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
        #[cfg(feature = "netstack")]
        Commands::Socks(args) => {
            proxy_cli::run_ip_proxy(&Config::load(path)?, args, Mode::Socks, cli.require_pq)
                .await?;
        }
        #[cfg(feature = "netstack")]
        Commands::HttpProxy(args) => {
            proxy_cli::run_ip_proxy(&Config::load(path)?, args, Mode::Http, cli.require_pq).await?;
        }
        Commands::NativeTun(args) => {
            let cfg = Config::load(path)?;
            let opts = args.net.options(&cfg, IP_SNI, cli.require_pq)?;
            let v4 = !args.tunnel.no_tunnel_ipv4;
            let v6 = !args.tunnel.no_tunnel_ipv6;
            let link = IpLink::native(usize::from(args.mtu), v4, v6)?;
            cfg.validate_addresses(v4, v6)?;
            #[cfg(target_os = "linux")]
            run_tun(&cfg, opts, args, link).await?;
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (opts, link);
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
async fn run_tun(cfg: &Config, opts: Options, args: TunArgs, link: IpLink) -> Result<()> {
    use tun::AbstractDevice;
    use usque_rs::tunnel;
    let tls = tls::prepare_tls_material(cfg)?;
    let settings = tun_device::TunConfig {
        mtu: u32::from(args.mtu),
        name: args.interface_name,
        ipv4: (!args.tunnel.no_tunnel_ipv4).then(|| cfg.ipv4.clone()),
        ipv6: (!args.tunnel.no_tunnel_ipv6).then(|| cfg.ipv6.clone()),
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
    let policy = args.tunnel.policy(link, cfg, "nativetun", interface);
    tunnel::maintain(&mut device, &tls, &opts, &policy, shutdown()).await
}
