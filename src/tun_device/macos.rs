use super::TunConfig;
use anyhow::Result;

#[cfg(target_os = "macos")]
pub(super) const PROGRAM: &str = "/sbin/ifconfig";

pub(super) fn validate_name(name: &str) -> Result<()> {
    // tun translates N into the one-based control unit N + 1.
    anyhow::ensure!(
        name == "utun"
            || name.strip_prefix("utun").is_some_and(|digits| {
                name.len() < 16
                    && digits.bytes().all(|b| b.is_ascii_digit())
                    && digits.parse::<u32>().is_ok_and(|n| n < u32::MAX)
            }),
        "invalid macOS TUN name: expected utun or utun followed by a decimal number (e.g. utun7)"
    );
    Ok(())
}

#[cfg(target_os = "macos")]
pub(super) fn prepare(config: &mut tun::Configuration, name: Option<&str>) {
    // No name selects control unit zero (kernel allocation). The crate
    // tries to parse an empty number if passed the literal name "utun".
    if let Some(name) = name.filter(|n| *n != "utun") {
        config.tun_name(name);
    }
    config.platform_config(|p| {
        // utun always has PI. true makes tun strip/add the address family
        // on read/write so the async caller sees only IP packets.
        p.packet_information(true).enable_routing(false);
    });
}

pub(super) fn commands(cfg: &TunConfig, name: &str) -> Vec<Vec<String>> {
    let mut commands = Vec::new();
    if let Some(ip) = cfg.ipv4 {
        commands.push(vec![
            name.into(),
            "inet".into(),
            ip.to_string(),
            ip.to_string(),
            "netmask".into(),
            "255.255.255.255".into(),
            "up".into(),
        ]);
    }
    if let Some(ip) = cfg.ipv6 {
        commands.push(vec![
            name.into(),
            "inet6".into(),
            ip.to_string(),
            "prefixlen".into(),
            "128".into(),
            "up".into(),
        ]);
    }
    commands.push(vec![
        name.into(),
        "mtu".into(),
        cfg.mtu.to_string(),
        "up".into(),
    ]);
    commands
}
