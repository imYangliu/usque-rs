use std::process::Command;

fn cli() -> Command {
    Command::new(
        std::env::var_os("USQUE_TEST_BIN").unwrap_or_else(|| env!("CARGO_BIN_EXE_usque-rs").into()),
    )
}

#[test]
fn compatibility_flags_parse_before_or_after_the_command() {
    for args in [
        vec![
            "-c",
            "/nonexistent-usque-file",
            "nativetun",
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
}
