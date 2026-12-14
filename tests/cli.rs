use std::process::Command;

fn cli() -> Command {
    Command::new(
        std::env::var_os("USQUE_TEST_BIN").unwrap_or_else(|| env!("CARGO_BIN_EXE_usque-rs").into()),
    )
}

#[cfg(feature = "netstack")]
#[test]
fn only_ip_proxies_accept_compact_tcp_buffers() {
    for mode in [
        "socks",
        "http-proxy",
        "l4-socks",
        "l4-http-proxy",
        "nativetun",
    ] {
        let run = |profile: &str| {
            cli()
                .args([
                    "-c",
                    "/nonexistent-usque-file",
                    mode,
                    "--tcp-buffers",
                    profile,
                ])
                .output()
                .unwrap()
                .status
                .code()
        };
        let expected = if matches!(mode, "socks" | "http-proxy") {
            1 // Parsed successfully, then failed to open the config.
        } else {
            2 // Rejected by clap.
        };
        for profile in ["compact", "standard"] {
            assert_eq!(run(profile), Some(expected), "{mode} {profile}");
        }
        assert_eq!(run("unknown"), Some(2));
    }
}

#[test]
fn compatibility_flags_parse_before_or_after_the_command() {
    for args in [
        vec![
            "-c",
            "/nonexistent-usque-file",
            "nativetun",
            "-i",
            "0",
            "--congestion-control",
            "bbr2",
            "-k",
            "30",
            "--always-reconnect",
            "--require-pq",
        ],
        vec![
            "nativetun",
            "-k",
            "30s",
            "--reconnect-delay",
            "250ms",
            "-c",
            "/nonexistent-usque-file",
        ],
        #[cfg(feature = "netstack")]
        vec![
            "socks",
            "-p",
            "1080",
            "--udp-timeout",
            "500ms",
            "--always-reconnect",
            "-c",
            "/nonexistent-usque-file",
        ],
        #[cfg(feature = "netstack")]
        vec![
            "http-proxy",
            "-m",
            "1280",
            "-S",
            "-l",
            "--system-dns",
            "-c",
            "/nonexistent-usque-file",
        ],
        #[cfg(feature = "registration")]
        vec!["enroll", "-c", "/nonexistent-usque-file"],
        vec!["doctor", "--offline", "-c", "/nonexistent-usque-file"],
        #[cfg(feature = "l4")]
        vec![
            "l4-socks",
            "-b",
            "127.0.0.1",
            "-p",
            "8011",
            "--system-dns",
            "-c",
            "/nonexistent-usque-file",
        ],
        #[cfg(feature = "l4")]
        vec![
            "l4-socks",
            "-l",
            "-d",
            "192.0.2.1",
            "--dns",
            "2001:db8::1",
            "-t",
            "700ms",
            "-c",
            "/nonexistent-usque-file",
        ],
        #[cfg(feature = "l4")]
        vec![
            "l4-http-proxy",
            "--on-connect",
            "/unused-hook",
            "--on-disconnect",
            "/unused-hook",
            "-u",
            "test",
            "-w",
            "test",
            "-c",
            "/nonexistent-usque-file",
        ],
    ] {
        let out = cli().args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("failed to read config"),
            "{out:?}"
        );
    }
}

#[test]
fn help_matches_the_selected_features() {
    let out = cli().arg("--help").output().unwrap();
    let help = String::from_utf8(out.stdout).unwrap();
    assert!(help.contains("nativetun") && help.contains("doctor"));
    assert_eq!(help.contains("l4-socks"), cfg!(feature = "l4"));
    assert_eq!(help.contains("register"), cfg!(feature = "registration"));
    assert_eq!(help.contains("account"), cfg!(feature = "registration"));
}

fn fixture() -> serde_json::Value {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let key = usque_rs::tls::KeyType::P384.generate().unwrap();
    serde_json::json!({
        "private_key":STANDARD.encode(key.private_key_to_der_pkcs8().unwrap()),
        "endpoint_pub_key":String::from_utf8(key.public_key_to_pem().unwrap()).unwrap(),
        "id":"sample-device", "access_token":"test-marker-never-display",
        "ipv4":"192.0.2.20", "ipv6":"2001:db8::20",
        "endpoint_v4":"192.0.2.1", "endpoint_v6":"2001:db8::1",
        "endpoint_h2_v4":"192.0.2.2", "endpoint_h2_v6":"2001:db8::2", "future_setting":17
    })
}

#[test]
fn doctor_validates_ip_families_and_is_safe_for_json_consumers() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.json");
    let mut cfg = fixture();
    for valid in [true, false] {
        if !valid {
            cfg["ipv6"] = "127.0.0.1".into();
        }
        std::fs::write(&path, cfg.to_string()).unwrap();
        let output = cli()
            .arg("-c")
            .arg(&path)
            .args(["doctor", "--offline", "--json"])
            .output()
            .unwrap();
        assert_eq!(output.status.success(), valid);
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["ok"], valid);
        assert_eq!(result["transport"], "http3");
        for log in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(log);
            for key in ["private_key", "access_token", "id"] {
                assert!(!text.contains(cfg[key].as_str().unwrap()));
            }
        }
    }
}

#[test]
fn export_converts_to_sec1_and_never_overwrites() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input.json");
    let out = dir.path().join("go.json");
    let cfg = fixture();
    std::fs::write(&input, cfg.to_string()).unwrap();
    let export = || {
        cli()
            .arg("-c")
            .arg(&input)
            .args(["export", "-o"])
            .arg(&out)
            .output()
            .unwrap()
    };
    assert!(export().status.success());
    let saved = std::fs::read(&out).unwrap();
    let result: serde_json::Value = serde_json::from_slice(&saved).unwrap();
    assert_eq!(result["future_setting"], 17);
    assert_eq!(result["endpoint_h2_v4"], cfg["endpoint_h2_v4"]);
    assert_eq!(result["endpoint_h2_v6"], cfg["endpoint_h2_v6"]);
    let der = STANDARD
        .decode(result["private_key"].as_str().unwrap())
        .unwrap();
    let original = STANDARD
        .decode(cfg["private_key"].as_str().unwrap())
        .unwrap();
    let key = boring::pkey::PKey::private_key_from_der(&original).unwrap();
    assert_eq!(der, key.ec_key().unwrap().private_key_to_der().unwrap());
    assert!(!export().status.success());
    assert_eq!(std::fs::read(&out).unwrap(), saved);
    assert_eq!(std::fs::read_to_string(&input).unwrap(), cfg.to_string());
}

#[cfg(feature = "netstack")]
#[test]
fn a_live_probe_cannot_be_requested_in_offline_mode() {
    let out = cli()
        .args(["doctor", "--offline", "--probe"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot be used with"));
}

#[cfg(feature = "netstack")]
#[test]
fn userspace_tcp_cannot_advertise_an_unreachable_mss() {
    for cmd in ["socks", "http-proxy"] {
        let out = cli()
            .args([cmd, "--mtu", "1500", "-c", "/nonexistent-usque-file"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("1280"));
    }
}

#[test]
fn doctor_rejects_unusable_addresses_offline() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("device.json");
    for (field, value) in [
        ("ipv4", "0.0.0.0"),
        ("ipv6", "::"),
        ("ipv4", "255.255.255.255"),
        ("ipv6", "ff02::1"),
        ("endpoint_v4", "0.0.0.0"),
    ] {
        let mut cfg = fixture();
        cfg[field] = value.into();
        std::fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
        let out = cli()
            .args(["doctor", "--offline", "--json", "-c"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(!out.status.success(), "{field}={value}");
        let result: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(result["ok"], false);
    }
}

#[cfg(feature = "registration")]
#[test]
fn interrupted_registration_has_an_explicit_local_recovery_path() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let absent = cli()
        .arg("-c")
        .arg(&path)
        .args(["enroll", "--resume"])
        .output()
        .unwrap();
    assert_eq!(absent.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&absent.stderr).contains(".pending"));
    let conflict = cli()
        .arg("-c")
        .arg(&path)
        .args(["enroll", "--resume", "--regen-key"])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(2));
    let denied = cli()
        .arg("-c")
        .arg(&path)
        .args(["register", "--jwt-file", "missing"])
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&denied.stderr).contains("terms not accepted"));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[cfg(all(unix, feature = "l4"))]
#[tokio::test]
async fn listener_recovers_after_the_child_reaches_its_fd_limit() -> anyhow::Result<()> {
    use std::{net::SocketAddr, process::Stdio, time::Duration};
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::TcpStream,
        time::timeout,
    };

    let tmp = tempfile::tempdir()?;
    let config = tmp.path().join("synthetic.json");
    std::fs::write(&config, fixture().to_string())?;
    // Only the isolated child has a low soft limit. No target dial or DNS lookup.
    let mut child = tokio::process::Command::new("sh")
        .args(["-c", r#"ulimit -n 24 && exec "$@""#, "test"])
        .arg(cli().get_program())
        .arg("-c")
        .arg(config)
        .args(["l4-socks", "--local-dns=false", "-p", "0"])
        .env("RUST_LOG", "info")
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .spawn()?;
    // Read the bound address from the child. Reserving and releasing a
    // parent-side port before exec leaves a race with other local processes.
    let mut logs = BufReader::new(child.stderr.take().unwrap()).lines();
    let addr: SocketAddr = timeout(Duration::from_secs(5), async {
        while let Some(line) = logs.next_line().await? {
            if let Some((_, address)) = line.split_once("SOCKS5 listening on ") {
                return anyhow::Ok(address.split_whitespace().next().unwrap().parse()?);
            }
        }
        anyhow::bail!("listener exited before reporting its address")
    })
    .await??;
    assert!(addr.ip().is_loopback() && addr.port() != 0);
    let greet = || async {
        let mut client = TcpStream::connect(addr).await?;
        client.write_all(&[5, 1, 0]).await?;
        let mut reply = [0; 2];
        client.read_exact(&mut reply).await?;
        assert_eq!(reply, [5, 0]);
        anyhow::Ok(client)
    };
    let mut first = timeout(Duration::from_secs(2), greet()).await??;
    let mut held = Vec::new();
    for _ in 0..24 {
        match timeout(Duration::from_millis(200), greet()).await {
            Ok(Ok(s)) => held.push(s),
            _ => break,
        }
    }
    assert!(!held.is_empty() && held.len() < 24);
    assert!(
        child.try_wait()?.is_none(),
        "accept error stopped the listener"
    );
    // An already accepted client must remain usable during resource pressure.
    first.write_all(&[5, 2, 0, 1]).await?;
    let mut reply = [0; 10];
    timeout(Duration::from_secs(1), first.read_exact(&mut reply)).await??;
    assert_eq!(&reply[..2], &[5, 7]);
    drop(held);
    let _new = timeout(Duration::from_secs(2), greet()).await??;
    child.kill().await?;
    Ok(())
}

#[cfg(feature = "registration")]
#[test]
fn account_help_and_license_sources() {
    for (args, expected) in [
        (vec!["account"], vec!["info", "devices", "set", "reset"]),
        (
            vec!["account", "set"],
            vec!["LICENSE-KEY", "--license-file <FILE>"],
        ),
        (vec!["account", "info"], vec!["--json"]),
        (vec!["account", "devices"], vec!["--json"]),
    ] {
        let output = cli().args(args).arg("--help").output().unwrap();
        assert!(output.status.success());
        let help = String::from_utf8(output.stdout).unwrap();
        for text in expected {
            assert!(help.contains(text), "{help}");
        }
    }
    for args in [
        vec!["set"],
        vec!["set", "test-key", "--license-file", "unused"],
        vec!["set", "--license-file"],
        vec!["reset", "--json"],
    ] {
        let output = cli().arg("account").args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("test-key"));
    }
}

#[cfg(feature = "registration")]
#[test]
fn account_commands_validate_credentials_and_secret_files_locally() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let mut cfg = fixture();
    cfg["access_token"] = "".into();
    std::fs::write(&path, cfg.to_string()).unwrap();
    let run = |args: &[&str], expected: &str| {
        let output = cli()
            .arg("account")
            .args(args)
            .arg("-c")
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let message = String::from_utf8(output.stderr).unwrap();
        assert!(message.contains(expected), "{message}");
        assert!(!message.contains("secret-marker"));
    };
    for args in [
        vec!["info", "--json"],
        vec!["devices", "--json"],
        vec!["set", "secret-marker"],
        vec!["reset"],
    ] {
        run(&args, "missing access token");
    }
    let keyfile = dir.path().join("key");
    let args = ["set", "--license-file", keyfile.to_str().unwrap()];
    for (contents, error) in [
        ("secret-marker\r\n".to_owned(), "missing access token"),
        (String::new(), "one non-empty line"),
        ("secret-marker\nsecond".to_owned(), "one non-empty line"),
        ("x".repeat(258), "secret file too large"),
    ] {
        std::fs::write(&keyfile, contents).unwrap();
        run(&args, error);
    }
    cfg["access_token"] = "test-only".into();
    std::fs::write(&path, cfg.to_string()).unwrap();
    std::fs::write(&keyfile, "secret-marker with space").unwrap();
    run(&args, "invalid license key");
    run(&["set", "secret-marker\n"], "invalid license key");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), cfg.to_string());
}

#[test]
fn http2_modes_require_an_explicit_ipv6_endpoint() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("http2.json");
    let mut config = fixture();
    config["endpoint_h2_v6"] = "".into();
    std::fs::write(&path, config.to_string())?;
    for mode in [
        "doctor",
        "nativetun",
        #[cfg(feature = "l4")]
        "l4-socks",
        #[cfg(feature = "l4")]
        "l4-http-proxy",
        #[cfg(feature = "netstack")]
        "socks",
        #[cfg(feature = "netstack")]
        "http-proxy",
    ] {
        let result = cli()
            .arg("-c")
            .arg(&path)
            .args([
                mode,
                "--http2",
                "-6",
                "--no-pmtud",
                "-i",
                "1350",
                "--congestion-control",
                "bbr2",
            ])
            .output()?;
        assert_eq!(result.status.code(), Some(1), "{mode}");
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("endpoint_h2_v6"),
            "{result:?}"
        );
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
#[test]
fn native_tun_rejects_persistence_before_loading_config() {
    let result = cli()
        .args(["-c", "/nonexistent-usque-file", "nativetun", "--persist"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("--persist is supported only on Linux")
    );
}

#[cfg(target_os = "windows")]
#[test]
fn missing_explicit_wintun_dll_does_not_fall_back_to_path() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("device.json");
    std::fs::write(&path, fixture().to_string())?;
    let result = cli()
        .arg("-c")
        .arg(path)
        .args(["nativetun", "-I", "--wintun-dll"])
        .arg(dir.path().join("missing.dll"))
        .output()?;
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("missing --wintun-dll file"));
    Ok(())
}
