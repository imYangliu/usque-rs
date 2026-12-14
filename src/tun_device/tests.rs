use super::*;

#[test]
fn interface_names_are_platform_specific() {
    for name in ["tun0", "a.b-c_d", "123456789012345"] {
        assert!(linux::validate_name(name).is_ok(), "{name:?}");
    }
    for name in ["", ".", "..", "tun 0", "tun/0", "1234567890123456"] {
        assert!(linux::validate_name(name).is_err(), "{name:?}");
    }
    for name in ["utun", "utun0", "utun7", "utun123"] {
        assert!(macos::validate_name(name).is_ok(), "{name:?}");
    }
    for name in [
        "",
        "eth0",
        "utun-1",
        "utun+1",
        "utun1x",
        "utun７",
        "utun4294967295",
        "utun4294967296",
    ] {
        assert!(macos::validate_name(name).is_err(), "{name:?}");
    }
    for name in ["usque", "My VPN", &"隧".repeat(64)] {
        assert!(windows::validate_name(name).is_ok(), "{name:?}");
    }
    for name in [
        "",
        " ",
        " a",
        "a ",
        "a\nb",
        "a\tb",
        "a\0b",
        "a\"b",
        "a'b",
        "123",
        "name=x",
        &"a".repeat(65),
    ] {
        assert!(windows::validate_name(name).is_err(), "{name:?}");
    }
}

fn settings(v4: bool, v6: bool) -> TunConfig {
    TunConfig {
        mtu: 1420,
        ipv4: v4.then(|| "192.0.2.9".parse().unwrap()),
        ipv6: v6.then(|| "2001:db8::9".parse().unwrap()),
    }
}

#[test]
fn ifconfig_only_sets_enabled_addresses_and_link() {
    let v4 = vec![
        "utun7",
        "inet",
        "192.0.2.9",
        "192.0.2.9",
        "netmask",
        "255.255.255.255",
        "up",
    ];
    let v6 = vec!["utun7", "inet6", "2001:db8::9", "prefixlen", "128", "up"];
    let link = vec!["utun7", "mtu", "1420", "up"];
    let build = |v4, v6| macos::commands(&settings(v4, v6), "utun7");
    assert_eq!(build(true, false), [v4.clone(), link.clone()]);
    assert_eq!(build(false, true), [v6.clone(), link.clone()]);
    assert_eq!(build(true, true), [v4, v6, link]);
}

#[test]
fn netsh_keeps_names_in_one_argument_and_uses_active_store() {
    let v4 = vec![
        "interface",
        "ipv4",
        "set",
        "address",
        "name=My VPN",
        "source=static",
        "address=192.0.2.9",
        "mask=255.255.255.255",
        "store=active",
    ];
    let mtu4 = vec![
        "interface",
        "ipv4",
        "set",
        "subinterface",
        "My VPN",
        "mtu=1420",
        "store=active",
    ];
    let v6 = vec![
        "interface",
        "ipv6",
        "add",
        "address",
        "My VPN",
        "2001:db8::9/128",
        "store=active",
    ];
    let mtu6 = vec![
        "interface",
        "ipv6",
        "set",
        "subinterface",
        "My VPN",
        "mtu=1420",
        "store=active",
    ];
    let build = |v4, v6| windows::commands(&settings(v4, v6), "My VPN");
    assert_eq!(build(true, false), [v4.clone(), mtu4.clone()]);
    assert_eq!(build(false, true), [v6.clone(), mtu6.clone()]);
    assert_eq!(build(true, true), [v4, mtu4, v6, mtu6]);
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn utun_async_io_strips_and_prepends_pi() -> Result<()> {
    use std::os::{fd::IntoRawFd, unix::net::UnixDatagram};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Exercise the same async adapter as maintain(), with a datagram pair
    // standing in for the kernel control socket. No root or real routes.
    let (fd, peer) = UnixDatagram::pair()?;
    peer.set_nonblocking(true)?;
    let mut config = tun::Configuration::default();
    macos::prepare(&mut config, Some("utun"));
    config.raw_fd(fd.into_raw_fd());
    let mut dev = tun::AsyncDevice::new(tun::create(&config)?)?;
    assert!(dev.packet_information());
    for (family, packet) in [(2_u32, vec![0x45; 20]), (30, vec![0x60; 40])] {
        let frame = [family.to_be_bytes().as_slice(), &packet].concat();
        let mut buf = [0; 64];
        peer.send(&frame)?;
        let len = dev.read(&mut buf).await?;
        assert_eq!(&buf[..len], packet);
        assert_eq!(dev.write(&packet).await?, packet.len());
        let len = peer.recv(&mut buf)?;
        assert_eq!(&buf[..len], frame);
    }
    Ok(())
}

#[test]
fn manual_configuration_aliases_select_the_same_mode() {
    use crate::{Cli, Commands};
    use clap::Parser;
    for option in ["-I", "--no-iproute2", "--no-auto-config"] {
        let cli = Cli::try_parse_from(["usque-rs", "nativetun", option]).unwrap();
        let Commands::NativeTun(args) = cli.command else {
            panic!("expected nativetun");
        };
        assert!(args.no_iproute2);
    }
}

#[test]
fn netsh_requires_a_confirmed_absent_ipv4_gateway() {
    assert!(windows::check_gateway(Err(tun::Error::InvalidConfig)).is_ok());
    assert!(windows::check_gateway(Ok("192.0.2.1".parse().unwrap())).is_err());
    assert!(windows::check_gateway(Err(tun::Error::NotImplemented)).is_err());
}
