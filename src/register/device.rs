//! The service may accept a PATCH before the client sees its response.
//! Save a new identity privately before attempting to change the remote key.
use super::Api;
use crate::{
    config::Config,
    tls::{self, KeyType},
};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::path::Path;

pub struct NewDevice<'a> {
    pub model: &'a str,
    pub locale: &'a str,
    pub jwt: Option<&'a str>,
    pub key_type: KeyType,
    pub name: Option<&'a str>,
}

pub enum Enrollment {
    Refresh,
    Rotate(KeyType),
    Resume,
}

fn generate(kind: KeyType) -> Result<String> {
    Ok(STANDARD.encode(kind.generate()?.ec_key()?.private_key_to_der()?))
}

fn check_pending(path: &str) -> Result<()> {
    ensure!(
        !Path::new(path).try_exists()?,
        "pending enrollment at {path}, inspect it or use enroll --resume first"
    );
    Ok(())
}

impl Api {
    /// Called only after the CLI has collected consent for registration.
    pub async fn create(&self, path: &str, device: NewDevice<'_>) -> Result<()> {
        let pending = format!("{path}.pending");
        check_pending(&pending)?;
        // Reserve a private file on the destination filesystem before POST.
        let mut cfg = Config {
            private_key: generate(device.key_type)?,
            ..Config::default()
        };
        cfg.save_new(&pending)?;
        let registered = match self.register(device.model, device.locale, device.jwt).await {
            Ok(account) => account,
            Err(error) => {
                // No token was received and no PATCH was attempted.
                std::fs::remove_file(&pending)?;
                return Err(error);
            }
        };
        cfg.id = registered.id;
        cfg.access_token = registered.token;
        cfg.license = registered.account.license.unwrap_or_default();
        cfg.save(&pending)?;
        self.finish(path, cfg, device.name, Some(&pending)).await
    }

    pub async fn enroll(&self, path: &str, action: Enrollment, name: Option<&str>) -> Result<()> {
        let pending = format!("{path}.pending");
        let (cfg, recovery) = match action {
            Enrollment::Resume => {
                let cfg = Config::load(&pending)?;
                ensure!(
                    !cfg.id.is_empty() && !cfg.access_token.is_empty(),
                    "registration did not return credentials, inspect {pending} before retrying"
                );
                (cfg, Some(pending))
            }
            Enrollment::Refresh => {
                let cfg = Config::load(path)?;
                check_pending(&pending)?;
                (cfg, None)
            }
            Enrollment::Rotate(kind) => {
                let mut cfg = Config::load(path)?;
                check_pending(&pending)?;
                cfg.private_key = generate(kind)?;
                cfg.save_new(&pending)?;
                (cfg, Some(pending))
            }
        };
        self.finish(path, cfg, name, recovery.as_deref()).await
    }

    async fn finish(
        &self,
        path: &str,
        original: Config,
        name: Option<&str>,
        pending: Option<&str>,
    ) -> Result<()> {
        let result = async {
            let key = tls::device_key(&original)?;
            let updated = self
                .enroll_key(
                    &original.id,
                    &original.access_token,
                    &key.public_key_to_der()?,
                    name,
                )
                .await?;
            let mut cfg = Config::from_account_data(
                &updated,
                &original.access_token,
                &key.ec_key()?.private_key_to_der()?,
            )?;
            cfg.endpoint_h2_v4 = original.endpoint_h2_v4;
            cfg.endpoint_h2_v6 = original.endpoint_h2_v6;
            cfg.extra = original.extra;
            if cfg.license.is_empty() {
                cfg.license = original.license;
            }
            tls::prepare_tls_material(&cfg)?;
            cfg.save(path)
        }
        .await;
        if let Some(recovery) = pending {
            result.with_context(|| {
                format!("kept private recovery file {recovery}, retry with enroll --resume")
            })?;
            std::fs::remove_file(recovery)
                .context("configuration saved, could not remove the private recovery file")?;
            Ok(())
        } else {
            result
        }
    }
}
