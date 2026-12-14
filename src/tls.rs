//! WARP authenticates the endpoint by the SPKI supplied during enrollment.
//! Device keys and short-lived client certificates never need temporary files.

use crate::config::Config;
use anyhow::{ensure, Context, Result};
use boring::{
    ec::{EcGroup, EcKey},
    nid::Nid,
    pkey::{PKey, Private, Public},
};
use clap::ValueEnum;

#[derive(Copy, Clone, ValueEnum, Debug, PartialEq, Eq)]
pub enum KeyType {
    #[value(name = "secp256r1", alias = "p256")]
    P256,
    #[value(name = "secp384r1", alias = "p384")]
    P384,
}

impl KeyType {
    pub fn generate(self) -> Result<PKey<Private>> {
        let curve = match self {
            Self::P256 => Nid::X9_62_PRIME256V1,
            Self::P384 => Nid::SECP384R1,
        };
        let group = EcGroup::from_curve_name(curve)?;
        Ok(PKey::from_ec_key(EcKey::generate(&group)?)?)
    }

    pub fn of(key: &PKey<Private>) -> Result<Self> {
        let ec = key.ec_key().context("device key must be ECDSA")?;
        ec.check_key().context("invalid device key")?;
        match ec.group().curve_name() {
            Some(Nid::X9_62_PRIME256V1) => Ok(Self::P256),
            Some(Nid::SECP384R1) => Ok(Self::P384),
            _ => anyhow::bail!("unsupported device curve, expected P-256 or P-384"),
        }
    }
}

#[derive(Clone)]
pub struct TlsMaterial {
    key: PKey<Private>,
    pin: PKey<Public>,
}

pub fn device_key(config: &Config) -> Result<PKey<Private>> {
    let der = config.get_ec_private_key_der()?;
    let key = PKey::private_key_from_der(&der)
        .context("expected an unencrypted SEC1 or PKCS#8 device key")?;
    KeyType::of(&key)?;
    Ok(key)
}

pub fn prepare_tls_material(config: &Config) -> Result<TlsMaterial> {
    let key = device_key(config)?;
    let pin = PKey::public_key_from_pem(config.endpoint_pub_key.as_bytes())
        .context("invalid endpoint public key PEM")?;
    ensure!(pin.ec_key().is_ok(), "endpoint public key must be ECDSA");
    Ok(TlsMaterial { key, pin })
}
use boring::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    ssl::{
        SslAlert, SslConnector, SslContextBuilder, SslInfoCallbackMode, SslMethod, SslVerifyError,
        SslVerifyMode,
    },
    x509::{X509Name, X509},
};
use std::sync::{Arc, OnceLock};

pub(crate) fn client_certificate(key: &PKey<Private>) -> Result<X509> {
    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    let serial = BigNum::from_u32(1)?.to_asn1_integer()?;
    builder.set_serial_number(&serial)?;
    let name = X509Name::builder()?.build();
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(key)?;
    let now = Asn1Time::days_from_now(0)?;
    let tomorrow = Asn1Time::days_from_now(1)?;
    builder.set_not_before(&now)?;
    builder.set_not_after(&tomorrow)?;
    let digest = match KeyType::of(key)? {
        KeyType::P256 => MessageDigest::sha256(),
        KeyType::P384 => MessageDigest::sha384(),
    };
    builder.sign(key, digest)?;
    Ok(builder.build())
}

fn matches_pin(peer: Option<&X509>, pin: &PKey<Public>) -> Result<()> {
    let cert = peer.context("missing endpoint certificate")?;
    ensure!(
        cert.public_key()?.public_eq(pin),
        "endpoint certificate does not match the pinned key"
    );
    Ok(())
}

/// Auditable negotiated TLS group for exactly one connection.
#[derive(Default, Clone)]
pub struct Handshake {
    group: Arc<OnceLock<&'static str>>,
    pin_result: Arc<OnceLock<Result<(), String>>>,
}

impl Handshake {
    pub fn check(
        &self,
        conn: &quiche::Connection<impl quiche::BufFactory>,
        require_pq: bool,
    ) -> Result<&'static str> {
        self.check_peer(conn.peer_cert().is_some(), require_pq)
    }

    fn check_peer(&self, present: bool, require_pq: bool) -> Result<&'static str> {
        if let Some(reason) = self.failure() {
            anyhow::bail!("{reason}");
        }
        ensure!(present, "endpoint sent no certificate");
        ensure!(
            self.pin_result.get().is_some(),
            "endpoint pin verification missing"
        );
        let group = self
            .group
            .get()
            .copied()
            .context("TLS key exchange unavailable")?;
        ensure!(
            !require_pq || group == "X25519MLKEM768",
            "post-quantum key exchange required"
        );
        Ok(group)
    }

    pub fn failure(&self) -> Option<&str> {
        self.pin_result.get()?.as_ref().err().map(String::as_str)
    }
}

impl TlsMaterial {
    pub fn key_type(&self) -> Result<KeyType> {
        KeyType::of(&self.key)
    }

    pub fn quic_config(&self, require_pq: bool) -> Result<(quiche::Config, Handshake)> {
        let mut tls = SslContextBuilder::new(SslMethod::tls())?;
        let info = self.configure(&mut tls, require_pq)?;
        let config = quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, tls)?;
        Ok((config, info))
    }

    fn configure(&self, tls: &mut SslContextBuilder, require_pq: bool) -> Result<Handshake> {
        tls.set_curves_list(if require_pq {
            "X25519MLKEM768"
        } else {
            "X25519MLKEM768:X25519:P-256:P-384"
        })?;
        let cert = client_certificate(&self.key)?;
        tls.set_certificate(&cert)?;
        tls.set_private_key(&self.key)?;
        tls.check_private_key()?;
        let info = Handshake::default();
        let verification = info.pin_result.clone();
        let pin = self.pin.clone();
        // The enrollment key is the trust anchor. Reject a mismatch before
        // sending our client certificate, including on a resumed connection.
        tls.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
            let result = matches_pin(ssl.peer_certificate().as_ref(), &pin);
            let _ = verification.set(result.as_ref().map(|_| ()).map_err(ToString::to_string));
            result.map_err(|_| SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE))
        });
        let group = info.group.clone();
        tls.set_info_callback(move |ssl, mode, _| {
            if mode == SslInfoCallbackMode::HANDSHAKE_DONE {
                if let Some(curve) = ssl.curve_name() {
                    let _ = group.set(curve);
                }
            }
        });
        Ok(info)
    }

    fn h2_connector(&self, require_pq: bool) -> Result<(SslConnector, Handshake)> {
        let mut tls = SslConnector::builder(SslMethod::tls())?;
        tls.set_alpn_protos(b"\x02h2")?;
        let info = self.configure(&mut tls, require_pq)?;
        Ok((tls.build(), info))
    }

    pub(crate) async fn connect_h2(
        &self,
        opts: &crate::transport::Options,
    ) -> Result<(tokio_boring::SslStream<tokio::net::TcpStream>, &'static str)> {
        let (connector, info) = self.h2_connector(opts.require_pq)?;
        let socket = tokio::net::TcpStream::connect(opts.endpoint).await?;
        socket.set_nodelay(true)?;
        let stream = tokio_boring::connect(connector.configure()?, &opts.sni, socket)
            .await
            .map_err(|err| match info.failure() {
                Some(reason) => anyhow::anyhow!("{reason}"),
                None => anyhow::anyhow!("HTTP/2 TLS handshake failed: {err}"),
            })?;
        let ssl = stream.ssl();
        let group = info.check_peer(ssl.peer_certificate().is_some(), opts.require_pq)?;
        ensure!(
            ssl.selected_alpn_protocol() == Some(b"h2"),
            "endpoint did not negotiate h2 ALPN"
        );
        Ok((stream, group))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use boring::{
        ec::{EcGroup, EcKey},
        nid::Nid,
        pkey::PKey,
    };

    #[test]
    fn can_authenticate_with_go_sec1_and_legacy_pkcs8_device_keys() {
        for curve in [Nid::X9_62_PRIME256V1, Nid::SECP384R1] {
            let ec = EcKey::generate(&EcGroup::from_curve_name(curve).unwrap()).unwrap();
            let key = PKey::from_ec_key(ec.clone()).unwrap();
            for der in [
                ec.private_key_to_der().unwrap(),
                key.private_key_to_der_pkcs8().unwrap(),
            ] {
                let cfg: Config = serde_json::from_value(serde_json::json!({
                    "private_key": STANDARD.encode(der),
                    "endpoint_pub_key":String::from_utf8(key.public_key_to_pem().unwrap()).unwrap(),
                    "endpoint_v4":"192.0.2.1","endpoint_v6":"2001:db8::1",
                    "ipv4":"192.0.2.20","ipv6":"2001:db8::20","id":"","access_token":""
                }))
                .unwrap();
                prepare_tls_material(&cfg).unwrap();
            }
        }
    }
}

#[cfg(test)]
#[test]
fn pin_rejects_missing_or_unrelated_peer_certificates() {
    let key = KeyType::P256.generate().unwrap();
    let cert = client_certificate(&key).unwrap();
    let other = client_certificate(&KeyType::P256.generate().unwrap()).unwrap();
    let public = PKey::public_key_from_der(&key.public_key_to_der().unwrap()).unwrap();
    assert!(matches_pin(None, &public).is_err());
    assert!(matches_pin(Some(&other), &public).is_err());
    matches_pin(Some(&cert), &public).unwrap();
}
