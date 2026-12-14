//! Loopback-only enrollment with intentionally incomplete POST responses,
//! ambiguous PATCH outcomes and a failed final file replacement.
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
        .context("expected content length")?
        .parse()?;
    ensure!(n < 65536, "unexpected request size");
    let mut body = vec![0; n];
    reader.read_exact(&mut body).await?;
    let json = serde_json::from_slice(&body)?;
    let data = serde_json::to_string(&response)?;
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
