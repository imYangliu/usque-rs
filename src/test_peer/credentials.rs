//! Ephemeral loopback credentials, also used for the isolated trace service.
use super::{Config, KeyType};
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD, Engine};
use boring::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    ssl::{select_next_proto, AlpnError, SslAcceptor, SslMethod, SslVerifyMode},
    x509::{extension::SubjectAlternativeName, X509Name, X509},
};

pub fn credentials(groups: &str, alpn: bool) -> Result<(Config, SslAcceptor, X509)> {
    let key = KeyType::P256.generate()?;
    let mut cert = X509::builder()?;
    let mut subject = X509Name::builder()?;
    subject.append_entry_by_text("CN", "loopback")?;
    let name = subject.build();
    cert.set_version(2)?;
    let serial = BigNum::from_u32(1)?.to_asn1_integer()?;
    cert.set_serial_number(&serial)?;
    cert.set_subject_name(&name)?;
    cert.set_issuer_name(&name)?;
    cert.set_pubkey(&key)?;
    let start = Asn1Time::days_from_now(0)?;
    let end = Asn1Time::days_from_now(1)?;
    cert.set_not_before(&start)?;
    cert.set_not_after(&end)?;
    let san = SubjectAlternativeName::new()
        .dns("www.cloudflare.com")
        .build(&cert.x509v3_context(None, None))?;
    cert.append_extension(&san)?;
    cert.sign(&key, MessageDigest::sha256())?;
    let cert = cert.build();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    acceptor.set_certificate(&cert)?;
    acceptor.set_private_key(&key)?;
    acceptor.set_curves_list(groups)?;
    let device = KeyType::P384.generate()?;
    let config = Config {
        private_key: STANDARD.encode(device.private_key_to_der()?),
        endpoint_pub_key: String::from_utf8(key.public_key_to_pem()?)?,
        endpoint_h2_v4: "127.0.0.1".into(),
        ipv4: "192.0.2.17".into(),
        ipv6: "2001:db8::17".into(),
        ..Config::default()
    };
    if alpn {
        acceptor.set_alpn_select_callback(|_, offered| {
            select_next_proto(b"\x02h2", offered).ok_or(AlpnError::ALERT_FATAL)
        });
        acceptor.set_verify_callback(
            SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
            move |_, ctx| {
                ctx.current_cert()
                    .and_then(|cert| cert.public_key().ok())
                    .is_some_and(|k| k.public_eq(&device))
            },
        );
    }
    Ok((config, acceptor.build(), cert))
}
