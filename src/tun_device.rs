//! Open a layer-3 device first. Only the explicit configuration step may
//! assign addresses or change the MTU. Routes and DNS belong to the operator.
use super::{shutdown, Config, TunArgs, IP_SNI};
use anyhow::{Context, Result};
use std::net::{Ipv4Addr, Ipv6Addr};
use tun::AbstractDevice;
use usque_rs::{
    tls,
    tunnel::{self, IpLink},
};

#[cfg(any(test, target_os = "linux"))]
mod linux;
#[cfg(any(test, target_os = "macos"))]
mod macos;
#[cfg(any(test, target_os = "windows"))]
mod windows;

#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(target_os = "windows")]
use windows as platform;

struct TunConfig {
    mtu: u32,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
}

fn create(args: &TunArgs) -> Result<tun::Device> {
    let mut config = tun::Configuration::default();
    config.layer(tun::Layer::L3);
    let name = args.interface_name.as_deref();
    #[cfg(target_os = "linux")]
    {
        if let Some(name) = name {
            linux::validate_name(name)?;
            config.tun_name(name);
        }
        config.platform_config(|p| {
            p.ensure_root_privileges(true);
        });
        tun::create(&config).context("failed to create TUN device")
    }
    #[cfg(target_os = "macos")]
    {
        macos::prepare(&mut config, name);
        tun::create(&config)
            .context("failed to open utun (run as root and choose a free utun number)")
    }
    #[cfg(target_os = "windows")]
    {
        let dll = windows::wintun_path(args.wintun_dll.as_deref())?;
        config
            .tun_name(name.unwrap_or("usque"))
            .platform_config(|p| p.wintun_file(dll));
        tun::create(&config).context(
            "failed to open Wintun: run as Administrator and supply a matching wintun.dll beside the executable, in PATH or via --wintun-dll",
        )
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
async fn configure(cfg: &TunConfig, name: &str) -> Result<()> {
    // Use the OS-reported name, including the kernel-assigned utun number.
    platform::validate_name(name)?;
    for args in platform::commands(cfg, name) {
        let output = tokio::process::Command::new(platform::PROGRAM)
            .args(&args)
            .output()
            .await
            .with_context(|| format!("failed to run {}", platform::PROGRAM))?;
        anyhow::ensure!(
            output.status.success(),
            "{} {args:?} failed ({}): {} {}",
            platform::PROGRAM,
            output.status,
            String::from_utf8_lossy(&output.stderr).trim(),
            String::from_utf8_lossy(&output.stdout).trim()
        );
    }
    Ok(())
}

pub(super) async fn run(path: &str, args: TunArgs, require_pq: bool) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    anyhow::ensure!(!args.persist, "--persist is supported only on Linux");
    #[cfg(not(target_os = "linux"))]
    if let Some(name) = args.interface_name.as_deref() {
        platform::validate_name(name)?;
    }
    let cfg = Config::load(path)?;
    let opts = args.net.options(&cfg, IP_SNI, require_pq)?;
    let v4 = !args.tunnel.no_tunnel_ipv4;
    let v6 = !args.tunnel.no_tunnel_ipv6;
    let link = IpLink::native(usize::from(args.mtu), v4, v6)?;
    cfg.validate_addresses(v4, v6)?;
    let tls = tls::prepare_tls_material(&cfg)?;
    let dev = create(&args)?;
    let interface = dev.tun_name().context("get TUN name")?;
    log::info!("TUN device created: {interface}");
    if !args.no_iproute2 {
        let settings = TunConfig {
            mtu: u32::from(args.mtu),
            ipv4: v4.then(|| cfg.ipv4.parse()).transpose()?,
            ipv6: v6.then(|| cfg.ipv6.parse()).transpose()?,
        };
        #[cfg(target_os = "windows")]
        if settings.ipv4.is_some() {
            windows::check_gateway(dev.destination())?;
        }
        #[cfg(target_os = "linux")]
        linux::configure(&settings, &interface).await?;
        #[cfg(not(target_os = "linux"))]
        configure(&settings, &interface).await?;
    }
    #[cfg(target_os = "linux")]
    let mut dev = dev;
    #[cfg(target_os = "linux")]
    if args.persist {
        dev.persist()?;
    }
    let mut device = tun::AsyncDevice::new(dev)?;
    let policy = args.tunnel.policy(link, &cfg, "nativetun", interface);
    tunnel::maintain(&mut device, &tls, &opts, &policy, shutdown()).await
}

#[cfg(test)]
mod tests;
