//! The complete binary, kernel TUN, QUIC and HTTP/3 run in the same
//! loopback-only network namespace. All keys are generated for this run.
use crate::test_peer::Peer;
use anyhow::{ensure, Context, Result};
use std::{
    fs,
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    process::Command,
    time::{sleep, timeout},
};

async fn ip(args: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new("ip").args(args).output().await?;
    ensure!(
        output.status.success(),
        "ip {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output.stdout)
}

async fn isolated() -> Result<()> {
    ensure!(
        fs::read_link("/proc/self/ns/net")? != fs::read_link("/proc/1/ns/net")?,
        "run in a fresh network namespace, see SETUP_NOTES.md"
    );
    let links: Vec<serde_json::Value> =
        serde_json::from_slice(&ip(&["-j", "link", "show"]).await?)?;
    ensure!(
        links.len() == 1 && links[0]["ifname"] == "lo",
        "expected only loopback"
    );
    ip(&["link", "set", "lo", "up"]).await?;
    Ok(())
}

async fn echo(socket: &UdpSocket, size: usize, rounds: usize) -> Result<()> {
    const WINDOW: usize = 16;
    let mut data = vec![0x5a; size];
    let mut reply = [0; 1500];
    let then = Instant::now();
    for batch in 0..rounds {
        data[1..5].copy_from_slice(&(batch as u32).to_be_bytes());
        for id in 0..WINDOW {
            data[0] = id as u8;
            ensure!(socket.send(&data).await? == size, "short UDP write");
        }
        timeout(Duration::from_secs(3), async {
            let mut seen = [false; WINDOW];
            for _ in 0..WINDOW {
                let n = socket.recv(&mut reply).await?;
                ensure!(n == size && reply[1..n] == data[1..], "corrupt echo");
                let id = usize::from(reply[0]);
                ensure!(id < WINDOW && !seen[id], "unexpected or duplicate echo");
                seen[id] = true;
            }
            anyhow::Ok(())
        })
        .await
        .context("missing tunneled UDP echo")??;
    }
    let count = WINDOW * rounds;
    let elapsed = then.elapsed();
    println!(
        "{} payload={size} echoes={count} elapsed_ms={:.3} echoes_per_sec={:.0}",
        if socket.local_addr()?.is_ipv4() {
            "IPv4"
        } else {
            "IPv6"
        },
        elapsed.as_secs_f64() * 1000.0,
        count as f64 / elapsed.as_secs_f64()
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires USQUE_TEST_BIN and a fresh Linux network namespace with TUN"]
async fn linux_offline_echo() -> Result<()> {
    isolated().await?;
    let rounds = std::env::var("USQUE_BENCH_ROUNDS").map_or(Ok(4), |s| s.parse::<usize>())?;
    ensure!((1..=8192).contains(&rounds), "rounds must be 1..8192");
    let bin = std::env::var_os("USQUE_TEST_BIN").context("supply an absolute USQUE_TEST_BIN")?;
    ensure!(
        std::path::Path::new(&bin).is_absolute(),
        "expected absolute binary path"
    );
    let mut peer = Peer::start(true, true).await?;
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("synthetic.json");
    peer.config
        .save_new(cfg.to_str().context("invalid test path")?)?;
    let mut child = Command::new(bin)
        .current_dir(tmp.path())
        .kill_on_drop(true)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .arg("-c")
        .arg(&cfg)
        .args([
            "nativetun",
            "-I",
            "-n",
            "uqtest",
            "--always-reconnect",
            "-P",
        ])
        .arg(peer.options.endpoint.port().to_string())
        .stdin(Stdio::null())
        .spawn()?;
    timeout(Duration::from_secs(8), async {
        while !fs::read_to_string("/proc/net/dev")?.contains("uqtest:") {
            ensure!(
                child.try_wait()?.is_none(),
                "client exited before creating TUN"
            );
            sleep(Duration::from_millis(10)).await;
        }
        anyhow::Ok(())
    })
    .await??;
    for args in [
        &[
            "link",
            "set",
            "uqtest",
            "mtu",
            "1280",
            "addrgenmode",
            "none",
        ][..],
        &["addr", "add", "192.0.2.17/32", "dev", "uqtest"],
        &[
            "-6",
            "addr",
            "add",
            "2001:db8::17/128",
            "dev",
            "uqtest",
            "nodad",
        ],
        &["link", "set", "uqtest", "up"],
        &["route", "add", "198.51.100.77/32", "dev", "uqtest"],
        &["-6", "route", "add", "2001:db8:1::77/128", "dev", "uqtest"],
    ] {
        ip(args).await?;
    }
    timeout(Duration::from_secs(6), peer.requests.recv())
        .await?
        .context("missing CONNECT-IP")?;
    for (local, remote) in [
        ("0.0.0.0:0", "198.51.100.77:30455"),
        ("[::]:0", "[2001:db8:1::77]:30455"),
    ] {
        let socket = UdpSocket::bind(local).await?;
        socket.connect(remote).await?;
        echo(&socket, 32, 1).await?;
        for size in [32, 1160] {
            echo(&socket, size, rounds).await?;
        }
    }
    child.kill().await?;
    child.wait().await?;
    Ok(())
}
