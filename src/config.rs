use anyhow::{Context, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

#[cfg(feature = "registration")]
use crate::register::AccountData;

#[derive(Default, Clone, Serialize, Deserialize)]
pub struct Config {
    pub private_key: String,
    pub endpoint_v4: String,
    pub endpoint_v6: String,
    pub endpoint_pub_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub license: String,
    pub id: String,
    pub access_token: String,
    pub ipv4: String,
    pub ipv6: String,
    // Keep H2 endpoints and future Go fields through re-enrollment.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

#[cfg(feature = "registration")]
fn address(value: &str) -> Result<IpAddr> {
    value
        .parse::<IpAddr>()
        .or_else(|_| value.parse::<SocketAddr>().map(|a| a.ip()))
        .context("invalid endpoint address")
}

pub(crate) fn unicast(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !matches!(ip,IpAddr::V4(a) if a.is_broadcast())
}

impl Config {
    pub fn validate_addresses(&self, ipv4: bool, ipv6: bool) -> Result<()> {
        if ipv4 {
            let ip = self
                .ipv4
                .parse::<Ipv4Addr>()
                .context("invalid tunnel IPv4")?;
            anyhow::ensure!(unicast(ip.into()), "invalid tunnel IPv4");
        }
        if ipv6 {
            let ip = self
                .ipv6
                .parse::<Ipv6Addr>()
                .context("invalid tunnel IPv6")?;
            anyhow::ensure!(unicast(ip.into()), "invalid tunnel IPv6");
        }
        Ok(())
    }

    pub fn endpoint(&self, ipv6: bool, port: u16) -> Result<SocketAddr> {
        let ip = if ipv6 {
            IpAddr::V6(self.endpoint_v6.parse().context("invalid endpoint_v6")?)
        } else {
            IpAddr::V4(self.endpoint_v4.parse().context("invalid endpoint_v4")?)
        };
        anyhow::ensure!(unicast(ip) && port != 0, "invalid endpoint address or port");
        Ok(SocketAddr::new(ip, port))
    }
    pub fn load(path: &str) -> Result<Self> {
        let data = fs::read_to_string(path)
            .with_context(|| format!("failed to read config from {path}"))?;
        serde_json::from_str(&data).map_err(|e| {
            anyhow::anyhow!(
                "invalid configuration JSON at line {}, column {}",
                e.line(),
                e.column()
            )
        })
    }

    pub fn save(&self, path: &str) -> Result<()> {
        self.write(Path::new(path), true)
    }

    pub fn save_new(&self, path: &str) -> Result<()> {
        self.write(Path::new(path), false)
    }

    fn write(&self, path: &Path, replace: bool) -> Result<()> {
        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        // NamedTempFile uses 0600 on Unix. Write on the same filesystem so
        // readers see the complete old file or the complete new one.
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        serde_json::to_writer_pretty(&mut tmp, self)?;
        tmp.as_file().sync_all()?;
        if replace {
            tmp.persist(path)
        } else {
            tmp.persist_noclobber(path)
        }
        .map_err(|e| e.error)
        .with_context(|| format!("failed to save config to {}", path.display()))?;
        #[cfg(unix)]
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    }

    #[cfg(feature = "registration")]
    pub fn from_account_data(
        account: &AccountData,
        token: &str,
        priv_key_der: &[u8],
    ) -> Result<Self> {
        let peer = account
            .config
            .peers
            .first()
            .context("enrollment returned no peers")?;
        let ep_v4 = address(&peer.endpoint.v4)?;
        let ep_v6 = address(&peer.endpoint.v6)?;
        anyhow::ensure!(
            ep_v4.is_ipv4() && ep_v6.is_ipv6(),
            "wrong endpoint address family"
        );
        anyhow::ensure!(unicast(ep_v4) && unicast(ep_v6), "invalid endpoint address");
        let cfg = Self {
            private_key: base64::engine::general_purpose::STANDARD.encode(priv_key_der),
            endpoint_v4: ep_v4.to_string(),
            endpoint_v6: ep_v6.to_string(),
            endpoint_pub_key: peer.public_key.clone(),
            license: account.account.license.clone().unwrap_or_default(),
            id: account.id.clone(),
            access_token: token.to_string(),
            ipv4: account.config.interface.addresses.v4.clone(),
            ipv6: account.config.interface.addresses.v6.clone(),
            extra: serde_json::Map::new(),
        };
        cfg.validate_addresses(true, true)?;
        Ok(cfg)
    }

    pub fn get_ec_private_key_der(&self) -> Result<Vec<u8>> {
        base64::engine::general_purpose::STANDARD
            .decode(&self.private_key)
            .with_context(|| "failed to decode private key from base64")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn go_config() -> serde_json::Value {
        json!({
            "private_key": "", "endpoint_pub_key": "",
            "endpoint_v4":"192.0.2.1","endpoint_v6":"2001:db8::1",
            "endpoint_h2_v4":"192.0.2.2","endpoint_h2_v6":"",
            "ipv4":"192.0.2.20","ipv6":"2001:db8::20",
            "id":"device", "access_token":"", "future_setting": true
        })
    }

    #[test]
    fn go_configuration_round_trips_without_a_license() {
        let src = go_config();
        let config: Config = serde_json::from_value(src.clone()).unwrap();
        let saved = serde_json::to_value(config).unwrap();
        assert_eq!(saved, src);
    }

    #[test]
    #[cfg(unix)]
    fn saving_replaces_an_existing_config_privately() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.json");
        fs::write(&path, b"old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let old_file = fs::File::open(&path).unwrap();
        let cfg: Config = serde_json::from_value(go_config()).unwrap();
        cfg.save(path.to_str().unwrap()).unwrap();
        let metadata = fs::metadata(&path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::io::read_to_string(old_file).unwrap(), "old");
        assert_eq!(
            serde_json::from_reader::<_, serde_json::Value>(fs::File::open(path).unwrap()).unwrap(),
            go_config()
        );
    }

    #[cfg(feature = "registration")]
    #[test]
    fn enrollment_preserves_endpoint_addresses_and_rejects_missing_peers() {
        let mut data: AccountData = serde_json::from_value(json!({
            "id":"device","account":{"id":"account"},
            "config":{"interface":{"addresses":{"v4":"192.0.2.20","v6":"2001:db8::20"}},
            "peers":[{"public_key":"placeholder","endpoint":{"v4":"192.0.2.1:443","v6":"[2001:db8:1::1:0]:0"}}]}
        })).unwrap();
        let cfg = Config::from_account_data(&data, "", &[]).unwrap();
        assert_eq!(cfg.endpoint_v4, "192.0.2.1");
        assert_eq!(cfg.endpoint_v6, "2001:db8:1::1:0");
        data.config.peers.clear();
        assert!(Config::from_account_data(&data, "", &[]).is_err());
    }
}
