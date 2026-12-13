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
        vec!["enroll", "-c", "/nonexistent-usque-file"],
        vec!["doctor", "--offline", "-c", "/nonexistent-usque-file"],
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
