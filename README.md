# usque-rs

English | [简体中文](README.zh-CN.md)

An independent Rust client for Cloudflare WARP over MASQUE. It can create a native TUN interface on Linux, macOS or Windows, proxy TCP over HTTP/3 or HTTP/2 CONNECT, or run a userspace IP stack with SOCKS5 UDP and tunneled DNS. It reads device configurations from [usque Go v5](https://github.com/Diniboy1123/usque/tree/v5.0.0) and earlier Rust builds.

## Quick start

[Download a Linux build](https://github.com/imYangliu/usque-rs/releases/latest) or build from source. For all proxy modes, choose the x86-64 or AArch64 archive without `-tun`. Download `SHA256SUMS` alongside the archive and run `sha256sum --check --ignore-missing SHA256SUMS` in that directory before extracting it. See the [build options](#choose-a-build) for smaller devices.

Use an existing private device configuration if you have one. The commands below build all modes, validate the file offline and perform a live end-to-end test. For a prebuilt archive, replace the first two lines with `bin=./usque-rs`. These checks need no TUN device or elevated privileges.

```sh
cargo build --locked --release --all-features
bin=./target/release/usque-rs
"$bin" -c config.json doctor --offline --json
"$bin" -c config.json doctor --probe --require-pq --json
"$bin" -c config.json socks -b 127.0.0.1 -p 1080
```

In a second terminal, send a request through SOCKS5 with proxy-side name resolution.

```sh
curl --noproxy '' --proxy socks5h://127.0.0.1:1080 https://www.cloudflare.com/cdn-cgi/trace
```

Look for `warp=on` or `warp=plus`. The trace also contains your public IP address. Redact it before sharing. To try the HTTP proxy, run `http-proxy` and use `--proxy http://127.0.0.1:8000` in curl.

## Choose a build

Build from the repository root with Rust 1.88 or newer, CMake 3.22 or newer, a C++17 compiler, Perl, Clang and libclang. See [setup notes](SETUP_NOTES.md) for build dependencies, platform routing, OpenWrt and isolated testing.

| Cargo flags after `cargo build --locked --release` | Commands included |
| --- | --- |
| `--no-default-features` | `nativetun` on Linux, macOS and Windows, `doctor`, `export`, `version` |
| Default | Above plus `register`, `enroll`, `account`, `l4-socks`, `l4-http-proxy` |
| `--features netstack` or `--all-features` | Above plus `socks`, `http-proxy` and `doctor --probe` |

For a gateway with pre-provisioned credentials, `--no-default-features --features netstack` includes all proxy modes without registration or account management. The IP proxies and L4 proxies work without kernel TUN support. Use `usque-rs <command> --help` to inspect the selected build.

## Choose a data path

| Command | Transport and use | Default DNS for target names |
| --- | --- | --- |
| `nativetun` | Native TUN over CONNECT-IP for routed IPv4 and IPv6 | Managed by your OS |
| `l4-socks` | SOCKS5 CONNECT over multiplexed HTTP/3 or HTTP/2 streams, TCP only | Quad9 from the host |
| `l4-http-proxy` | Plain HTTP/1 and HTTPS CONNECT over the same L4 transport | Quad9 from the host |
| `socks` | Userspace TCP and SOCKS5 UDP ASSOCIATE over CONNECT-IP | Quad9 inside the tunnel |
| `http-proxy` | Plain HTTP/1 and HTTPS CONNECT over the userspace IP stack | Quad9 inside the tunnel |

Choose `socks` when an application needs UDP or tunnel-side DNS. Choose `l4-socks` for TCP-only traffic when local DNS is acceptable. All proxy modes bind loopback by default. SOCKS uses port 1080 and HTTP uses 8000. A bind outside loopback requires a username and password. Proxy authentication travels over the local client connection in cleartext, so keep that connection on a trusted network.

- Set `-b` and `-p` to change the listener. Use `-p 0` to select an available port and read the bound address from the startup log. Use `-u NAME --password-file FILE` to keep the password out of the process list. The file must contain one line. Protect it like a device configuration.
- Set `-d IP` repeatedly to select DNS servers. The userspace modes send these queries through the tunnel unless you add `-l`. Use `-l --system-dns` for the system resolver. In L4 modes `--system-dns` suffices and `--local-dns=false` restricts clients to numeric addresses.
- Set `-t 2s` for the DNS deadline, `--connect-timeout 15s` for connection setup and `--max-connections 256` for the listener limit. Each target gets at most four distinct addresses and two simultaneous attempts. If the first address stalls, the next connection attempt starts after 250 ms.
- If the OS runs short of descriptors the listener backs off from 25 ms to 500 ms. It keeps existing clients and handles shutdown while waiting. Check the startup warning against the process soft limit. Each active UDP association also needs a local socket.
- In `socks` and `http-proxy`, `--tcp-buffers compact` reduces the receive and send buffers per TCP socket from 128/64 KiB to 32/16 KiB. This saves 144 KiB of [buffer capacity](SETUP_NOTES.md#userspace-tcp-memory). Keep the default `standard` for large transfers or high-latency paths where smaller windows can limit throughput.
- A SOCKS5 UDP association lives as long as its TCP control connection and accepts one client address and port. `--udp-timeout 60s` retires an idle upstream socket. The next datagram opens another one. Zero disables expiry. Only unfragmented SOCKS datagrams that fit the inner MTU are supported.
- Up to four DNS lookups can run at once per association. Packets for the same name and port share an in-flight lookup and keep their submission order. At most 64 packets can await DNS, including those waiting for a resolver slot. Overflow and failed sends appear in the [userspace counters](SETUP_NOTES.md#userspace-counters).
- L4 opens a shared HTTP/3 or HTTP/2 session on demand. Each TCP connection gets its own flow-controlled stream. A GOAWAY drains accepted streams while new dials open a new session. Four draining sessions can coexist with a new one. If all five are draining, a new dial fails immediately with HTTP 503, SOCKS general failure or Rust's `WouldBlock`. Dials can resume when a slot becomes free. Losing a session ends its active TCP streams. The client never replays application data or retries targets through a direct host TCP socket.

## Native TUN

All builds support `nativetun`. It sets the MTU and enabled addresses (IPv4 /32 and IPv6 /128). You choose routes and DNS. Use `-I`, `--no-iproute2` or `--no-auto-config` to manage link configuration yourself. Only Linux accepts `--persist`.

- [Linux](SETUP_NOTES.md#native-tun-on-linux) requires `/dev/net/tun` and network administration privileges.
- [macOS](SETUP_NOTES.md#native-tun-on-macos) uses `sudo ./usque-rs -c config.json nativetun`. Omit `-n` or use `-n utun` for automatic naming. For a single test destination, substitute the logged interface in `sudo route add -host 1.1.1.1 -interface utun7`.
- [Windows](SETUP_NOTES.md#native-tun-on-windows) requires Administrator privileges and a matching [Wintun DLL](https://www.wintun.net/). Place `wintun.dll` beside the executable or specify `--wintun-dll PATH`. Run `.\usque-rs.exe -c config.json nativetun`. The default adapter is `usque`. A temporary route can be added with `netsh interface ipv4 add route 1.1.1.1/32 usque store=active`.

Check for an existing host route first, keep the outer endpoint on the original uplink and follow the linked cleanup steps.

## Inspect and manage a device

`-c PATH` defaults to `config.json` and works on either side of the command name. Credentials, exported files and recovery files are private. Store them outside source control. On Unix, new files use mode 0600 and are atomically installed in the destination directory.

| Command | Effect |
| --- | --- |
| `doctor --offline` | Validate local key, pin format, tunnel addresses, chosen endpoint and transport settings. No network access. |
| `doctor` | Verify the TLS pin and open CONNECT-IP, reporting the transport, the negotiated group, handshake duration and IP datagram budget. |
| `doctor --probe` | Additionally resolve A and AAAA via 1.1.1.1 in the tunnel, validate HTTPS certificates and confirm WARP on both IP families. |
| `export -o go.json` | Write a new Go-compatible SEC1 device configuration. Refuses to replace an existing file. |
| `register` | Create a device after explicit terms acceptance. Prompts before replacing an existing configuration. |
| `enroll` | Refresh the existing enrollment with its current device key. |
| `enroll --regen-key` | Generate and enroll a replacement key. This can disconnect other copies of this device. |
| `enroll --resume` | Retry a pending enrollment using the saved identity. No new registration or key rotation. |

Diagnostics accept `--json`, emit a single result on stdout and exit nonzero on failure. Logs go to stderr. Offline success only validates the local file. A live handshake verifies the enrollment pin. Only the optional probe tests the data path.

Registration requires agreement to [Cloudflare's terms](https://www.cloudflare.com/application/terms/). Use `--accept-tos` only if you already accept them. For an access assertion, prefer `--jwt-file FILE`. `register` and `enroll --regen-key` default to `--key-type secp256r1`. P-384 is available as `secp384r1` for compatible clients. Input keys may be unencrypted SEC1 or PKCS#8 DER encoded as base64. A refresh preserves unknown Go fields and any configured HTTP/2 endpoints.

Before changing a remote key, the client saves `CONFIG.pending` next to the configuration. If a PATCH fails or saving the result fails, keep both files. Retry with the same `-c CONFIG` and `enroll --resume`, repeating `-n NAME` if necessary. When registration was interrupted before the service supplied an ID and token, the pending file alone cannot recover that account. Inspect it privately before deciding whether to move it aside.

### Manage a WARP account

The `registration` feature (enabled by default) includes these commands. They use the device ID and access token from `-c PATH`. Keep account output private. Both text and JSON can include the full license key.

| Command | Effect |
| --- | --- |
| `usque-rs account info [--json]` | Show the current account, including WARP+ quota or managed organization when available. JSON output is one object. |
| `usque-rs account devices [--json]` | List bound devices and their activation status. JSON output is one array. |
| `usque-rs account set --license-file FILE` | Bind a WARP+ license from a private file and save it locally. |
| `usque-rs account set <LICENSE-KEY>` | Bind the key directly. This Go-compatible form can expose it in shell history and process listings. |
| `usque-rs account reset` | Unbind this device and remove the saved license from the configuration. |

Supply exactly one key source. Prefer a file containing one non-empty line of up to 255 bytes. Keys cannot contain whitespace or control characters. Both `set` and `reset` atomically replace the local configuration after the API succeeds. If the command reports a local save failure after remote success, check `account info` and the local file before retrying.

## Transport controls

HTTP/3 over QUIC is the default. Add `--http2` to `nativetun`, `socks`, `http-proxy`, `l4-socks`, `l4-http-proxy` or `doctor` to use HTTP/2 over TLS/TCP. Both transports are built into every profile, including `--no-default-features`. Command availability still follows the build table above.

```sh
usque-rs doctor --http2 --json
usque-rs doctor --probe --http2 --json  # requires netstack
usque-rs l4-socks --http2
```

HTTP/2 uses Go v5's `endpoint_h2_v4` (default `162.159.198.2`). With `-6`, set `endpoint_h2_v6` explicitly. The port defaults to 443. Only HTTP/3 uses `--max-udp-payload`, `--no-pmtud` and `--congestion-control`. For HTTP/2, `doctor` reports `transport=http2`, `udp_pmtu=null` and the inner link MTU (1280) as `max_ip_datagram`.

- The enrollment SPKI authenticates the server during TLS. There is no switch to disable pin verification. The default key exchange offers X25519MLKEM768 with classical fallback. `--require-pq` permits only the hybrid group on the outer TLS connection. The ECDSA device key and the TLS negotiated by applications are independent.
- The outer path uses IPv4 by default. `-6` chooses an IPv6 endpoint. `-P` changes the outer port (UDP for HTTP/3, TCP for HTTP/2) and `-s` changes SNI. In IP tunnel modes, `-F` disables inner IPv4 and `-S` disables inner IPv6. At least one inner family is required.
- The default QUIC controller is CUBIC. To compare BBR2 on a particular path, use `--congestion-control bbr2` on a proxy, `nativetun` or `doctor`. The driver honors future release times from quiche while continuing to receive traffic. Linux uses a monotonic timer when available. Other platforms use the Tokio timer, which can add delay for short intervals.
- The default inner MTU is 1280. Userspace TCP has a fixed MSS and accepts 576–1280 for IPv4-only operation or 1280 with IPv6. Native TUN supports larger settings and reports oversized packets with ICMP where applicable. The path must support at least 1280 inner bytes for IPv6.
- `--max-udp-payload` caps PMTU discovery at 1452 by default. On Linux, discovery also limits probes to the initial route MTU minus IP and UDP headers when the kernel reports that MTU. `-i` and `--initial-packet-size` are compatibility aliases for this **cap**. Go v5 uses an initial size. Zero here restores the default. `--no-pmtud` uses a fixed outer limit. Check `doctor` for the resulting inner budget.
- `-k 30s` controls keepalive, zero disables it. The default idle timeout is 90 seconds. Durations accept integer seconds or units such as `500ms`. IP tunnels preserve the first packet during connection setup, retry with bounded backoff and expire stale traffic. `--always-reconnect` starts immediately and retries while idle. `--stats-period 0` disables periodic counters.
- Optional `--on-connect` and `--on-disconnect` executables receive [connection context](SETUP_NOTES.md#hooks) in a restricted environment. TUN and userspace IP modes run hooks per session. L4 runs hooks per selected stream.

Port forwarding remains unimplemented. For behavior and performance checks see [validation](docs/validation.md).

## Project status

This fork continues [Diniboy1123’s Rust port](https://github.com/Diniboy1123/usque-rs) of [usque](https://github.com/Diniboy1123/usque). It has no affiliation with or endorsement by Cloudflare. Service behavior can change. Use the service responsibly and follow its terms. The software is provided under the [MIT license](LICENSE.md), without warranty. Report security issues privately and keep credentials, traces and subscription details out of public reports.
