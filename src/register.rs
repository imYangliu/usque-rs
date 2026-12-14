//! WARP registration, enrollment and account management. Only tests can point the API
//! at a different host. Never forward credentials on an HTTP redirect.
mod device;
use crate::config::Config;
use anyhow::{bail, Context, Result};
use base64::Engine;
use boring::rand::rand_bytes;
pub use device::{Enrollment, NewDevice};
use reqwest::{Method, RequestBuilder, Response};
use serde::{Deserialize, Serialize};
use std::time::Duration;

const API_URL: &str = "https://api.cloudflareclient.com";
const API_VERSION: &str = "v0a4471";
const DEFAULT_USER_AGENT: &str = "WARP for Android";
const CF_CLIENT_VERSION: &str = "a-6.35-4471";

#[derive(Serialize)]
struct Registration {
    key: String,
    install_id: String,
    fcm_token: String,
    tos: String,
    model: String,
    serial_number: String,
    os_version: String,
    key_type: String,
    tunnel_type: String,
    locale: String,
}

#[derive(Serialize)]
struct DeviceUpdate {
    key: String,
    key_type: String,
    tunnel_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[derive(Deserialize, Clone)]
pub struct AccountData {
    pub id: String,
    #[serde(default)]
    pub account: Account,
    pub config: WarpConfig,
}

#[derive(Deserialize)]
struct Registered {
    id: String,
    token: String,
    #[serde(default)]
    account: Account,
}

#[derive(Deserialize, Clone, Default)]
pub struct Account {
    pub license: Option<String>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
pub struct AccountDetails {
    pub id: String,
    pub account_type: String,
    pub created: String,
    pub updated: String,
    pub managed: String,
    pub organization: String,
    pub role: String,
    pub license: String,
    pub premium_data: u64,
    pub quota: u64,
    pub warp_plus: bool,
    pub referral_count: u64,
    pub referral_renewal_countdown: u64,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
pub struct AccountDevice {
    pub id: String,
    #[serde(rename = "type")]
    pub device_type: String,
    pub model: String,
    pub name: String,
    pub created: String,
    pub activated: String,
    pub active: bool,
    pub role: String,
}

#[derive(Deserialize, Clone)]
pub struct WarpConfig {
    pub peers: Vec<Peer>,
    pub interface: Interface,
}

#[derive(Deserialize, Clone)]
pub struct Peer {
    pub public_key: String,
    pub endpoint: Endpoint,
}

#[derive(Deserialize, Clone)]
pub struct Endpoint {
    pub v4: String,
    pub v6: String,
}

#[derive(Deserialize, Clone)]
pub struct Interface {
    pub addresses: Addresses,
}

#[derive(Deserialize, Clone)]
pub struct Addresses {
    pub v4: String,
    pub v6: String,
}

impl DeviceUpdate {
    fn new(public_key: &[u8], name: Option<&str>) -> Self {
        // The API expects the MASQUE label even when the SPKI contains P-384.
        Self {
            key: base64::engine::general_purpose::STANDARD.encode(public_key),
            key_type: "secp256r1".into(),
            tunnel_type: "masque".into(),
            name: name.filter(|s| !s.is_empty()).map(str::to_owned),
        }
    }
}

async fn check_status(response: Response) -> Result<Response> {
    let status = response.status();
    if !status.is_success() {
        // API errors can echo device data. Never append the raw body.
        let code = response
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|v| v["errors"][0]["code"].as_i64());
        if let Some(code) = code {
            bail!("WARP API returned {status}, code {code}");
        }
        bail!("WARP API returned {status}");
    }
    Ok(response)
}

async fn response<T: serde::de::DeserializeOwned>(response: Response) -> Result<T> {
    check_status(response)
        .await?
        .json()
        .await
        .map_err(|_| anyhow::anyhow!("invalid WARP account response"))
}

fn random_wg_pubkey() -> Result<String> {
    let mut key = [0u8; 32];
    rand_bytes(&mut key)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(key))
}

fn random_android_serial() -> Result<String> {
    let mut serial = [0u8; 8];
    rand_bytes(&mut serial)?;
    Ok(hex::encode(serial))
}

fn cf_time_string() -> String {
    chrono::Utc::now()
        .format("%Y-%m-%dT%H:%M:%S%.3f+00:00")
        .to_string()
}

fn http_client() -> reqwest::ClientBuilder {
    use reqwest::header::{HeaderMap, HeaderValue};
    let mut headers = HeaderMap::new();
    headers.insert("User-Agent", HeaderValue::from_static(DEFAULT_USER_AGENT));
    headers.insert(
        "CF-Client-Version",
        HeaderValue::from_static(CF_CLIENT_VERSION),
    );
    headers.insert(
        "Content-Type",
        HeaderValue::from_static("application/json; charset=UTF-8"),
    );
    headers.insert("Connection", HeaderValue::from_static("Keep-Alive"));

    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .default_headers(headers)
}

pub struct Api {
    client: reqwest::Client,
    endpoint: String,
}

impl Api {
    pub fn new() -> Result<Self> {
        Ok(Self {
            client: http_client()
                .build()
                .context("failed to build HTTP client")?,
            endpoint: format!("{API_URL}/{API_VERSION}/reg"),
        })
    }

    async fn register(&self, model: &str, locale: &str, jwt: Option<&str>) -> Result<Registered> {
        let wg_key = random_wg_pubkey()?;
        let serial = random_android_serial()?;

        let reg = Registration {
            key: wg_key,
            install_id: String::new(),
            fcm_token: String::new(),
            tos: cf_time_string(),
            model: model.to_string(),
            serial_number: serial,
            os_version: String::new(),
            key_type: "curve25519".to_string(),
            tunnel_type: "wireguard".to_string(),
            locale: locale.to_string(),
        };

        let mut req = self.client.post(&self.endpoint).json(&reg);
        if let Some(jwt) = jwt {
            let mut value =
                reqwest::header::HeaderValue::from_str(jwt).context("invalid JWT header")?;
            value.set_sensitive(true);
            req = req.header("CF-Access-Jwt-Assertion", value);
        }

        let resp = req.send().await.context("registration request failed")?;
        response(resp).await
    }

    fn device_request(
        &self,
        method: Method,
        id: &str,
        token: &str,
        suffix: &str,
    ) -> Result<RequestBuilder> {
        anyhow::ensure!(
            !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "invalid device id"
        );
        anyhow::ensure!(!token.is_empty(), "missing access token");
        Ok(self
            .client
            .request(method, format!("{}/{id}{suffix}", self.endpoint))
            .bearer_auth(token))
    }

    async fn account_get<T: serde::de::DeserializeOwned>(
        &self,
        cfg: &Config,
        suffix: &str,
    ) -> Result<T> {
        let resp = self
            .device_request(Method::GET, &cfg.id, &cfg.access_token, suffix)?
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("account request failed")?;
        response(resp).await
    }

    pub async fn account_info(&self, cfg: &Config) -> Result<AccountDetails> {
        self.account_get(cfg, "/account").await
    }

    pub async fn account_devices(&self, cfg: &Config) -> Result<Vec<AccountDevice>> {
        self.account_get(cfg, "/account/devices").await
    }

    /// Bind a license, or unbind the device when passed None.
    pub async fn update_license(&self, path: &str, license: Option<&str>) -> Result<()> {
        let mut cfg = Config::load(path)?;
        let method = if license.is_some() {
            Method::PUT
        } else {
            Method::DELETE
        };
        let mut req = self.device_request(method, &cfg.id, &cfg.access_token, "/account")?;
        if let Some(key) = license {
            anyhow::ensure!(
                !key.is_empty() && !key.chars().any(|c| c.is_control() || c.is_whitespace()),
                "invalid license key"
            );
            req = req.json(&serde_json::json!({"license": key}));
        }
        let resp = req
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("license request failed")?;
        // Successful writes can have an empty body.
        check_status(resp).await?;
        cfg.license = license.unwrap_or_default().to_owned();
        cfg.save(path)
            .context("remote license update succeeded but saving the local configuration failed")
    }

    async fn enroll_key(
        &self,
        id: &str,
        token: &str,
        public_key: &[u8],
        device_name: Option<&str>,
    ) -> Result<AccountData> {
        let update = DeviceUpdate::new(public_key, device_name);
        let resp = self
            .device_request(Method::PATCH, id, token, "")?
            .json(&update)
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("enrollment request failed")?;
        let account: AccountData = response(resp).await?;
        anyhow::ensure!(account.id == id, "enrollment returned a different device");
        Ok(account)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn enrollment_uses_the_masque_key_label_for_both_curves() {
        for kind in [crate::tls::KeyType::P256, crate::tls::KeyType::P384] {
            let key = kind.generate().unwrap();
            let update = DeviceUpdate::new(&key.public_key_to_der().unwrap(), None);
            let json = serde_json::to_value(&update).unwrap();
            assert_eq!(json["key_type"], "secp256r1");
            assert_eq!(json["tunnel_type"], "masque");
            assert!(json.get("name").is_none());
            let encoded = base64::engine::general_purpose::STANDARD
                .decode(json["key"].as_str().unwrap())
                .unwrap();
            let pubkey = boring::pkey::PKey::public_key_from_der(&encoded).unwrap();
            assert!(pubkey.public_eq(&key));
        }
    }
}

#[cfg(test)]
mod api_tests;
