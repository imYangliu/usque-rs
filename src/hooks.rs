//! Lifecycle hooks receive only the explicit USQUE_* context and PATH.
use std::{net::SocketAddr, time::Duration};
use tokio::time::timeout;

pub struct Hooks {
    pub mode: &'static str,
    pub connect: Option<std::path::PathBuf>,
    pub disconnect: Option<std::path::PathBuf>,
    pub interface: String,
    pub ipv4: String,
    pub ipv6: String,
}

impl Hooks {
    pub(crate) async fn run(
        &self,
        connected: bool,
        endpoint: SocketAddr,
        target: Option<SocketAddr>,
    ) {
        let (event, path) = if connected {
            ("connect", &self.connect)
        } else {
            ("disconnect", &self.disconnect)
        };
        let Some(path) = path else {
            return;
        };
        // Do not pass through proxy credentials or the enrollment token.
        let mut command = tokio::process::Command::new(path);
        command
            .kill_on_drop(true)
            .stdin(std::process::Stdio::null())
            .env_clear()
            .env(
                "PATH",
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            )
            .env("USQUE_EVENT", event)
            .env("USQUE_MODE", self.mode)
            .env("USQUE_IPV4", &self.ipv4)
            .env("USQUE_IPV6", &self.ipv6)
            .env("USQUE_IFACE", &self.interface)
            .env("USQUE_ENDPOINT", endpoint.to_string());
        if let Some(target) = target {
            command.env("USQUE_TARGET", target.to_string());
        }
        let result = timeout(Duration::from_secs(5), command.status()).await;
        if !matches!(result, Ok(Ok(s)) if s.success()) {
            log::warn!("{event} hook failed or timed out: {result:?}");
        }
    }
}
