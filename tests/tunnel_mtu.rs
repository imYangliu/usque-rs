//! Actual Linux TUN exercises, explicitly opt in using --ignored in a fresh
//! network namespace with /dev/net/tun and CAP_NET_ADMIN. Errors are failures.
#![cfg(target_os = "linux")]

use tun::AbstractDevice;

fn check_tun(mtu: u16, version: u8, len: usize) -> anyhow::Result<()> {
    let mut config = tun::Configuration::default();
    config.layer(tun::Layer::L3);
    let mut device = tun::create(&config)?;
    device.set_mtu(mtu)?;
    device.enabled(true)?;
    assert_eq!(device.mtu()?, mtu);
    let mut packet = vec![0u8; len];
    if version == 4 {
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..20].copy_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
    } else {
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
        packet[6] = 17;
        packet[7] = 64;
        packet[8..12].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
        packet[24..28].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
        packet[23] = 1;
        packet[39] = 2;
    }
    assert_eq!(usque_rs::packet::prepare_outgoing(&mut packet)?, version);
    assert_eq!(device.send(&packet)?, len);
    Ok(())
}

#[test]
#[ignore = "requires Linux TUN in an isolated network namespace"]
fn linux_tun_boundaries() -> anyhow::Result<()> {
    for (mtu, version, size) in [
        (576, 4, 100),
        (9000, 4, 8000),
        (1280, 6, 1280),
        (9000, 6, 8000),
    ] {
        check_tun(mtu, version, size)?;
    }
    Ok(())
}
