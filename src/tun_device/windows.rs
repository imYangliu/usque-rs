use super::TunConfig;
use anyhow::Result;

#[cfg(target_os = "windows")]
pub(super) const PROGRAM: &str = "netsh";

pub(super) fn validate_name(name: &str) -> Result<()> {
    // netsh also accepts interface indices. Never let an all-numeric
    // adapter name select some other interface by index.
    anyhow::ensure!(
        !name.is_empty() && name.chars().count() <= 64 && name.trim() == name
            && !name.chars().any(char::is_control) && !name.contains(['"', '\'', '='])
            && !name.bytes().all(|b| b.is_ascii_digit()),
        "invalid Windows adapter name: use 1-64 characters, without quotes, controls, '=' or outer whitespace, and not a numeric index"
    );
    Ok(())
}

#[cfg(target_os = "windows")]
pub(super) fn wintun_path(path: Option<&std::path::Path>) -> Result<std::path::PathBuf> {
    use std::env;
    // Resolve the DLL before loading it with elevated privileges. Avoid
    // implicitly searching the current working directory.
    if let Some(path) = path {
        anyhow::ensure!(
            path.is_file(),
            "missing --wintun-dll file: {}",
            path.display()
        );
        return Ok(std::path::absolute(path)?);
    }
    let beside_exe = env::current_exe()?.with_file_name("wintun.dll");
    let paths = env::var_os("PATH").unwrap_or_default();
    let candidates = env::split_paths(&paths)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("wintun.dll"));
    std::iter::once(beside_exe)
        .chain(candidates)
        .find(|file| file.is_file())
        .ok_or_else(|| anyhow::anyhow!(
            "Wintun requires Administrator privileges and wintun.dll beside the executable, in PATH or via --wintun-dll"
        ))
}

// netsh "ipv4 set address" removes previous gateways on this adapter.
// tun 0.7.22 returns InvalidConfig specifically when no IPv4 gateway exists.
pub(super) fn check_gateway(gateway: tun::Result<std::net::IpAddr>) -> Result<()> {
    match gateway {
        Err(tun::Error::InvalidConfig) => Ok(()),
        Ok(_) => anyhow::bail!(
            "Wintun adapter already has an IPv4 gateway: choose a free name or use -I"
        ),
        Err(error) => Err(anyhow::Error::new(error)
            .context("cannot check the Wintun adapter gateway before IPv4 configuration")),
    }
}

pub(super) fn commands(cfg: &TunConfig, name: &str) -> Vec<Vec<String>> {
    let mtu = |family: &str| {
        vec![
            "interface".into(),
            family.into(),
            "set".into(),
            "subinterface".into(),
            name.into(),
            format!("mtu={}", cfg.mtu),
            "store=active".into(),
        ]
    };
    let mut commands = Vec::new();
    if let Some(ip) = cfg.ipv4 {
        commands.push(vec![
            "interface".into(),
            "ipv4".into(),
            "set".into(),
            "address".into(),
            format!("name={name}"),
            "source=static".into(),
            format!("address={ip}"),
            "mask=255.255.255.255".into(),
            "store=active".into(),
        ]);
        commands.push(mtu("ipv4"));
    }
    if let Some(ip) = cfg.ipv6 {
        commands.push(vec![
            "interface".into(),
            "ipv6".into(),
            "add".into(),
            "address".into(),
            name.into(),
            format!("{ip}/128"),
            "store=active".into(),
        ]);
        commands.push(mtu("ipv6"));
    }
    commands
}
