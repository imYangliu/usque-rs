#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::Result;

pub(super) fn validate_name(name: &str) -> Result<()> {
    anyhow::ensure!(
        !name.is_empty()
            && name.len() < 16
            && name != "."
            && name != ".."
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "invalid Linux TUN name"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) async fn configure(cfg: &super::TunConfig, tun_name: &str) -> Result<()> {
    use futures::stream::TryStreamExt;

    let (connection, handle, _) =
        rtnetlink::new_connection().context("failed to create netlink connection")?;
    tokio::spawn(connection);

    let mut links = handle
        .link()
        .get()
        .match_name(tun_name.to_owned())
        .execute();
    let link = links
        .try_next()
        .await
        .context("failed to query link")?
        .context("TUN device not found via netlink")?;
    let link_index = link.header.index;

    handle
        .link()
        .set(link_index)
        .mtu(cfg.mtu)
        .execute()
        .await
        .context("failed to set MTU")?;
    log::info!("MTU set to {}", cfg.mtu);

    if let Some(addr) = cfg.ipv4 {
        handle
            .address()
            .add(link_index, std::net::IpAddr::V4(addr), 32)
            .replace()
            .execute()
            .await
            .context("failed to add IPv4 address")?;
        log::info!("IPv4 /32 added");
    }

    if let Some(addr) = cfg.ipv6 {
        handle
            .address()
            .add(link_index, std::net::IpAddr::V6(addr), 128)
            .replace()
            .execute()
            .await
            .context("failed to add IPv6 address")?;
        log::info!("IPv6 /128 added");
    }

    handle
        .link()
        .set(link_index)
        .up()
        .execute()
        .await
        .context("failed to bring link up")?;
    log::info!("Link {tun_name} is UP");

    Ok(())
}
