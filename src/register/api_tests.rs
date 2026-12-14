//! Loopback-only registration, enrollment and account requests.
use super::*;
use crate::{
    config::Config,
    tls::{self, KeyType},
};
use base64::engine::general_purpose::STANDARD;
use serde_json::{json, Value};
use std::path::Path;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    time::timeout,
};

async fn local() -> Result<(Api, TcpListener)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let api = Api {
        client: http_client()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()?,
        endpoint: format!("http://{}/{API_VERSION}/reg", listener.local_addr()?),
    };
    Ok((api, listener))
}

async fn exchange(
    listener: &TcpListener,
    status: &str,
    response: Value,
) -> Result<(String, Value)> {
    let (socket, _) = timeout(Duration::from_secs(3), listener.accept()).await??;
    respond(socket, status, response).await
}
async fn respond(
    socket: tokio::net::TcpStream,
    status: &str,
    response: Value,
) -> Result<(String, Value)> {
    let mut reader = BufReader::new(socket);
    let mut headers = String::new();
    while headers.len() < 16384 && !headers.ends_with("\r\n\r\n") {
        ensure!(
            reader.read_line(&mut headers).await? > 0,
            "incomplete headers"
        );
    }
    let headers = headers.to_ascii_lowercase();
    let n: usize = headers
        .lines()
        .find_map(|s| s.strip_prefix("content-length: "))
        .unwrap_or("0")
        .parse()?;
    ensure!(n < 65536, "unexpected request size");
    let mut body = vec![0; n];
    reader.read_exact(&mut body).await?;
    let json = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body)?
    };
    let data = if response.is_null() {
        String::new()
    } else {
        serde_json::to_string(&response)?
    };
    let reply=format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",data.len());
    reader.get_mut().write_all(reply.as_bytes()).await?;
    Ok((headers, json))
}

use anyhow::ensure;

fn updated() -> Result<Value> {
    let endpoint = KeyType::P256.generate()?;
    Ok(json!({
        "id":"device-test",
        "config":{
            "interface":{"addresses":{"v4":"192.0.2.7","v6":"2001:db8::7"}},
            "peers":[{"public_key":String::from_utf8(endpoint.public_key_to_pem()?)?,
            "endpoint":{"v4":"192.0.2.1:443","v6":"[2001:db8::1]:0"}}]
        }
    }))
}

fn request() -> NewDevice<'static> {
    NewDevice {
        model: "test",
        locale: "en_US",
        jwt: Some("fake-assertion"),
        key_type: KeyType::P384,
        name: Some("example"),
    }
}

#[tokio::test]
async fn interrupted_registration_resumes_the_same_key_without_a_second_post() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("config.json");
    let path = path.to_str().unwrap();
    let pending = format!("{path}.pending");
    let (api, listener) = local().await?;
    let server = tokio::spawn(async move {
        let (post, body) = exchange(
            &listener,
            "200 OK",
            json!({"id":"device-test","token":"test-only","account":{"license":"local"}}),
        )
        .await?;
        assert!(post.starts_with("post /v0a4471/reg http/1.1"));
        assert!(post.contains("cf-access-jwt-assertion: fake-assertion"));
        assert!(post.contains("cf-client-version: a-6.35-4471"));
        assert_eq!(body["key_type"], "curve25519");
        assert_eq!(body["tunnel_type"], "wireguard");
        assert_eq!(STANDARD.decode(body["key"].as_str().unwrap())?.len(), 32);
        assert_eq!(body["serial_number"].as_str().unwrap().len(), 16);
        let (patch, update) = exchange(
            &listener,
            "503 Unavailable",
            json!({"errors":[{"code":53,"message":"test-only"}]}),
        )
        .await?;
        assert!(patch.starts_with("patch /v0a4471/reg/device-test http/1.1"));
        assert!(patch.contains("authorization: bearer test-only"));
        assert!(!patch.contains("cf-access-jwt-assertion"));
        assert_eq!(update["name"], "example");
        assert_eq!(update["key_type"], "secp256r1");
        assert_eq!(update["tunnel_type"], "masque");
        let (retry, second) = exchange(&listener, "200 OK", updated()?).await?;
        assert!(retry.starts_with("patch "));
        assert_eq!(update["key"], second["key"]);
        anyhow::Ok(update)
    });
    let err = api.create(path, request()).await.unwrap_err();
    let message = format!("{err:#}");
    assert!(
        message.contains("code 53") && message.contains("--resume"),
        "{message}"
    );
    assert!(!message.contains("test-only"));
    let saved = Config::load(&pending)?;
    assert_eq!(saved.id, "device-test");
    assert_eq!(saved.access_token, "test-only");
    assert!(!Path::new(path).exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&pending)?.permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(api
        .create(path, request())
        .await
        .unwrap_err()
        .to_string()
        .contains("pending"));
    api.enroll(path, Enrollment::Resume, Some("example"))
        .await?;
    let cfg = Config::load(path)?;
    let update = server.await??;
    assert_eq!(
        update["key"],
        STANDARD.encode(tls::device_key(&cfg)?.public_key_to_der()?)
    );
    assert_eq!(cfg.private_key, saved.private_key);
    assert_eq!(cfg.license, "local");
    assert_eq!(tls::prepare_tls_material(&cfg)?.key_type()?, KeyType::P384);
    assert!(!Path::new(&pending).exists());
    Ok(())
}

#[tokio::test]
async fn failed_save_after_rotation_never_discards_the_enrolled_key() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let target = dir.path().join("config.json");
    let path = target.to_str().unwrap();
    let pending = format!("{path}.pending");
    let mut cfg = Config::from_account_data(
        &serde_json::from_value(updated()?)?,
        "test-only",
        &KeyType::P256.generate()?.ec_key()?.private_key_to_der()?,
    )?;
    cfg.endpoint_h2_v4 = "192.0.2.2".into();
    cfg.endpoint_h2_v6 = "2001:db8::2".into();
    cfg.extra.insert("future_field".to_owned(), json!(42));
    cfg.save(path)?;
    let (api, listener) = local().await?;
    let change = target.clone();
    let server = tokio::spawn(async move {
        // Wait until the request has been sent and the old config has been read.
        let (socket, _) = timeout(Duration::from_secs(3), listener.accept()).await??;
        std::fs::rename(&change, change.with_extension("old"))?;
        std::fs::create_dir(&change)?;
        let (head, first) = respond(socket, "200 OK", updated()?).await?;
        assert!(head.starts_with("patch "));
        let (_, second) = exchange(&listener, "200 OK", updated()?).await?;
        assert_eq!(first["key"], second["key"]);
        anyhow::Ok(())
    });
    let error = api
        .enroll(path, Enrollment::Rotate(KeyType::P384), None)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("--resume"));
    assert_ne!(Config::load(&pending)?.private_key, cfg.private_key);
    std::fs::remove_dir(&target)?;
    std::fs::rename(target.with_extension("old"), &target)?;
    assert_eq!(Config::load(path)?.private_key, cfg.private_key);
    api.enroll(path, Enrollment::Resume, None).await?;
    let final_cfg = Config::load(path)?;
    assert_eq!(final_cfg.endpoint_h2_v4, cfg.endpoint_h2_v4);
    assert_eq!(final_cfg.endpoint_h2_v6, cfg.endpoint_h2_v6);
    assert_eq!(final_cfg.extra, cfg.extra);
    assert_eq!(
        tls::prepare_tls_material(&final_cfg)?.key_type()?,
        KeyType::P384
    );
    assert!(!Path::new(&pending).exists());
    server.await??;
    Ok(())
}

#[tokio::test]
async fn refresh_rejects_a_different_device_and_redacts_the_body() -> Result<()> {
    let (api, listener) = local().await?;
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("device.json");
    let path = file.to_str().unwrap();
    let cfg = Config::from_account_data(
        &serde_json::from_value(updated()?)?,
        "test-only",
        &KeyType::P256.generate()?.ec_key()?.private_key_to_der()?,
    )?;
    cfg.save(path)?;
    let original = std::fs::read(&file)?;
    let server = tokio::spawn(async move {
        let mut answer = updated()?;
        answer["id"] = "unrelated-device".into();
        exchange(&listener, "200 OK", answer).await?;
        exchange(&listener, "200 OK", json!({"id":{"secret":"test-only"}})).await?;
        anyhow::Ok(())
    });
    for expected in ["different device", "invalid WARP account"] {
        let e = api
            .enroll(path, Enrollment::Refresh, None)
            .await
            .unwrap_err();
        let message = format!("{e:#}");
        assert!(message.contains(expected), "{message}");
        assert!(!message.contains("test-only"));
        assert_eq!(std::fs::read(&file)?, original);
    }
    server.await??;
    Ok(())
}

fn account_config() -> Config {
    Config {
        id: "device-test".into(),
        access_token: "test-only".into(),
        license: "old-key".into(),
        endpoint_h2_v4: "192.0.2.2".into(),
        ..Config::default()
    }
}

async fn account_exchange(
    listener: &TcpListener,
    method: &str,
    suffix: &str,
    status: &str,
    reply: Value,
) -> Result<Value> {
    let (head, body) = exchange(listener, status, reply).await?;
    assert_eq!(
        head.lines().next().unwrap(),
        format!("{method} /v0a4471/reg/device-test/account{suffix} http/1.1")
    );
    assert!(head
        .lines()
        .any(|line| line == "authorization: bearer test-only"));
    assert!(!head.contains("cf-access-jwt-assertion"));
    Ok(body)
}

#[tokio::test]
async fn account_info_handles_consumer_and_managed_accounts() -> Result<()> {
    let (api, listener) = local().await?;
    let cfg = account_config();
    for fields in [
        json!({"id":"consumer","account_type":"plus","role":"owner","license":"test-key",
            "created":"2026-01-01T12:00:00Z","updated":"2026-02-01T12:00:00Z",
            "premium_data":5_000_000_000_u64,"quota":6_000_000_000_u64,"warp_plus":true,
            "referral_count":3,"referral_renewal_countdown":42}),
        json!({"id":"team","managed":"2026-01-01T12:00:00Z","organization":"example"}),
    ] {
        let mut reply = fields.clone();
        reply["extra"] = "private".into();
        let (info, body) = tokio::join!(
            api.account_info(&cfg),
            account_exchange(&listener, "get", "", "200 OK", reply)
        );
        assert!(body?.is_null());
        let info = info?;
        if info.id == "team" {
            assert!(!info.warp_plus && info.license.is_empty());
        }
        let encoded = serde_json::to_value(info)?;
        assert!(encoded.get("extra").is_none());
        for (key, value) in fields.as_object().unwrap() {
            assert_eq!(&encoded[key], value);
        }
    }
    Ok(())
}

#[tokio::test]
async fn account_devices_round_trip_type_and_default_missing_fields() -> Result<()> {
    let (api, listener) = local().await?;
    let cfg = account_config();
    let devices = json!([{"id":"one","type":"Android","model":"phone","name":"example",
        "created":"2026-01-01T12:00:00Z","activated":"2026-02-01T12:00:00Z",
        "active":true,"role":"owner"},{"id":"two"}]);
    let (result, body) = tokio::join!(
        api.account_devices(&cfg),
        account_exchange(&listener, "get", "/devices", "200 OK", devices.clone())
    );
    assert!(body?.is_null());
    let result = result?;
    assert_eq!(result.len(), 2);
    assert_eq!(result[0].device_type, "Android");
    assert!(!result[1].active && result[1].name.is_empty());
    assert_eq!(serde_json::to_value(result)?[0], devices[0]);
    Ok(())
}

#[tokio::test]
async fn account_set_and_reset_only_change_the_saved_license() -> Result<()> {
    let (api, listener) = local().await?;
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("device.json");
    let path = file.to_str().unwrap();
    let mut expected = account_config();
    expected.save(path)?;
    for (method, key, body) in [
        ("put", Some("new-key"), json!({"license":"new-key"})),
        ("delete", None, Value::Null),
    ] {
        let (result, sent) = tokio::join!(
            api.update_license(path, key),
            account_exchange(&listener, method, "", "200 OK", Value::Null)
        );
        assert_eq!(sent?, body);
        result?;
        expected.license = key.unwrap_or_default().into();
        let saved: Value = serde_json::from_slice(&std::fs::read(path)?)?;
        assert_eq!(saved, serde_json::to_value(&expected)?);
        assert_eq!(Config::load(path)?.license, expected.license);
    }
    Ok(())
}

#[tokio::test]
async fn account_rejects_errors_and_redirects_without_disclosing_secrets_or_saving() -> Result<()> {
    let (api, listener) = local().await?;
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("device.json");
    let path = file.to_str().unwrap();
    account_config().save(path)?;
    let original = std::fs::read(path)?;
    for (status, expected) in [
        ("403 Forbidden", "code 123"),
        ("307 Temporary Redirect\r\nLocation: /redirected", "307"),
    ] {
        let reply = json!({"errors":[{"code":123,"message":"private response"}]});
        let (result, sent) = tokio::join!(
            api.update_license(path, Some("new-key")),
            account_exchange(&listener, "put", "", status, reply)
        );
        assert_eq!(sent?, json!({"license":"new-key"}));
        let msg = format!("{:#}", result.unwrap_err());
        assert!(msg.contains(expected), "{msg}");
        for secret in ["test-only", "new-key", "private response"] {
            assert!(!msg.contains(secret));
        }
        assert_eq!(std::fs::read(path)?, original);
    }
    let cfg = account_config();
    let (result, sent) = tokio::join!(
        api.account_info(&cfg),
        account_exchange(
            &listener,
            "get",
            "",
            "200 OK",
            json!({"quota":"private response"})
        )
    );
    sent?;
    let err = result.err().context("accepted invalid account response")?;
    assert_eq!(format!("{err:#}"), "invalid WARP account response");
    Ok(())
}

#[tokio::test]
async fn account_validates_device_credentials_and_license_before_sending() -> Result<()> {
    let (api, listener) = local().await?;
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("device.json");
    let path = file.to_str().unwrap();
    let mut cfg = account_config();
    for id in ["", "../account", "x?query", "dévice", "x_y"] {
        cfg.id = id.into();
        cfg.save(path)?;
        assert_eq!(
            api.update_license(path, None)
                .await
                .unwrap_err()
                .to_string(),
            "invalid device id"
        );
    }
    cfg = account_config();
    cfg.access_token.clear();
    cfg.save(path)?;
    assert_eq!(
        api.update_license(path, Some("new-key"))
            .await
            .unwrap_err()
            .to_string(),
        "missing access token"
    );
    account_config().save(path)?;
    for key in ["", "a b", "x\ny", "a\t", "a\u{00a0}", "b\x7f", "a\0b"] {
        assert_eq!(
            api.update_license(path, Some(key))
                .await
                .unwrap_err()
                .to_string(),
            "invalid license key"
        );
    }
    assert!(timeout(Duration::from_millis(30), listener.accept())
        .await
        .is_err());
    Ok(())
}

#[tokio::test]
async fn account_reports_remote_success_when_local_save_fails() -> Result<()> {
    let (api, listener) = local().await?;
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("device.json");
    let path = file.to_str().unwrap();
    account_config().save(path)?;
    let server = async {
        let (socket, _) = timeout(Duration::from_secs(3), listener.accept()).await??;
        std::fs::rename(&file, file.with_extension("old"))?;
        std::fs::create_dir(&file)?;
        respond(socket, "200 OK", Value::Null).await
    };
    let (result, sent) = tokio::join!(api.update_license(path, None), server);
    sent?;
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("remote license update succeeded")
            && msg.contains("local configuration failed")
    );
    Ok(())
}
