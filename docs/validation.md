# How to validate a build

## Local checks

From a clean checkout, start with the locked dependency graph. The unit and CLI integration tests use generated credentials and local peers. No WARP device, terms acceptance or registration is needed.

```sh
cargo fmt --all --check
cargo clippy --locked --all-features --all-targets -- -D warnings
cargo clippy --locked --no-default-features --all-targets -- -D warnings
cargo test --locked
cargo test --locked --no-default-features
cargo test --locked --all-features
cargo +1.88.0 check --locked --all-features --all-targets
cargo +1.88.0 check --locked --no-default-features --all-targets
```

The test suite covers SEC1 and PKCS#8 keys, atomic exports, interrupted enrollment, pin mismatch, strict hybrid key exchange, missing HTTP/3 DATAGRAM support, packet bounds, stream cancellation, proxy authentication, dual-stack selection, DNS and UDP associations. A local HTTP fixture checks request bodies and recovery after failed updates.

Run `cargo test --locked account` to check consumer and managed responses, device lists, authenticated license changes, redirect rejection, error redaction, local persistence and CLI input handling. The fixture uses loopback and cannot confirm whether the live API will accept a request. Run `cargo test --locked h2_endpoint` for address selection and validation. The `export_converts` test checks that both configured HTTP/2 addresses survive export to `go.json`.

## Native TUN checks

The four Ubuntu jobs cover default, TUN-only, full and Rust 1.88 builds. The full Linux job also runs `scripts/check_linux.py` in isolated namespaces. The macOS and Windows jobs run full Clippy and tests plus `cargo check --locked --no-default-features`. Neither desktop job requires an elevated driver session.

Run `cargo test --locked --no-default-features --bin usque-rs tun_device` on any supported OS for name validation, manual configuration aliases and exact command arguments in dual-stack and single-family modes. On macOS the same test suite uses a Unix datagram pair with `tun::AsyncDevice` to check both directions of the four-byte big-endian address-family header. `packet_information(true)` strips it on read and adds it on write. The tunnel sees raw IP. On Windows, the CLI suite also checks an explicit missing DLL path. Both desktop platforms reject `--persist` before loading credentials.

For privileged checks, use a disposable host with a provisioned account. Follow the [macOS utun](../SETUP_NOTES.md#native-tun-on-macos) or [Windows Wintun](../SETUP_NOTES.md#native-tun-on-windows) instructions.

1. Record default routes and DNS before starting. Open a fresh interface with `-I`. Verify no configured addresses, fallback IPv4 alias or requested MTU were applied by the client. Account for OS-generated link-local addresses. The [local tun patch](../vendor/tun/README.md) prevents implicit assignment even when IPv4 is disabled.
2. Repeat without `-I`, then with `-F` and `-S` separately. Check the logged name, enabled /32 and /128 addresses and MTU with `ifconfig` or `Get-NetIPAddress` and `Get-NetIPInterface`. Check the original uplink still reaches the outer endpoint.
3. Use the single-host route example for an enabled family. Check the trace reports WARP, remove the route and stop with Ctrl+C. Compare the default routes and DNS with the starting state. Unit tests alone cannot establish driver operation or live connectivity.

## HTTP/2 loopback checks

Run `cargo test --locked --all-features --test http2` for a pinned BoringSSL peer and `cargo test --locked --all-features http2_probe` for a complete isolated trace. The TUN-only profile also runs the core transport and CLI tests with `cargo test --locked --no-default-features --test http2`.

- The peer requires classic CONNECT to `cloudflareaccess.com:443` with `cf-connect-proto: cf-connect-ip`, `pq-enabled: false` and an empty User-Agent. Each DATAGRAM capsule carries a type of zero, a QUIC variable-length size and the raw IP packet. The peer splits DATA frames and injects an unknown capsule. Run `cargo test --locked capsule` for length limits and byte-by-byte decoding.
- The CLI test checks `doctor --http2 --json` and deliberately resets tunneled DNS during `doctor --probe --http2`. The probe must fail. A separate success test runs DNS and both HTTPS traces on virtual IP peers using an ephemeral trust root. The production probe uses the public root store.
- Check the cold packet, idle reconnect, zero-window timeout, ICMP feedback, dual-stack bursts, proxy half-close, cancellation and GOAWAY cases. A fifth retiring session must cause immediate backpressure until a slot opens.

For a live check with a provisioned account, run `usque-rs doctor --http2 --probe --json` with netstack. Expect `transport` to be `http2`, a verified pin, `connect_ip` set to `ok`, and both WARP flags true. HTTP/3 remains the default. Outer IPv4 uses `endpoint_h2_v4` or `162.159.198.2` in HTTP/2 mode. Add `-6` only with a configured `endpoint_h2_v6`. Loopback results alone cannot establish public endpoint availability.

## Resource pressure and transport behavior

Run these targeted regressions with `cargo test --locked --all-features FILTER`. They use local sockets, in-process virtual devices and test keys. Keep performance timing separate from pass/fail checks.

| Filter | Invariant |
| --- | --- |
| `listener_recovers` | On Unix only the child runs with a 24-descriptor limit. The same process serves an existing client and accepts another within two seconds after release. |
| `delayed_dns` | Bursts of 1, 4, 8 and 32 packets per name cross a delayed resolver and an echo peer. Return each batch in one burst and verify all 45 replies and the counters. |
| `proxy::udp` | Count queue overflow, invalid targets, timeouts and oversized datagrams. A control socket close cancels a stalled relay. |
| `drain` | Four draining sessions still leave a fresh dial slot. Exhaustion fails promptly and freeing a slot permits a new request. |
| `exhausted_l4` | Both CONNECT and ordinary HTTP respond with 503 when the shared driver is busy. The peer receives no extra requests. |
| `flow_control` | One active stream transfers 1.2 million bytes beside 32 idle ones while respecting stream credit. |
| `partial_reads_only` | Partial reads leave the driver asleep. Freeing queue space wakes a stalled driver once. Dropping the stream still wakes the driver. |
| `tcp_connect_and_half_close` | Check data transfer, half-close and rejection of closed ports with both TCP profiles. |
| `only_ip_proxies_accept` | Only `socks` and `http-proxy` accept the two TCP profiles. Unknown profiles fail to parse. |
| `tx_buffer` | Packet storage stays at the same address through CONNECT-IP framing. Reused storage exposes only initialized bytes. |
| `cold_virtual` | A single packet can start the tunnel. Dual-stack bursts retain packet sizes and sequence numbers. |
| `transport::` | CUBIC is the default. A queued packet survives cancellation, the timer can be rearmed, and shutdown remains bounded. |

For A/B work, use the same locked toolchain and release profile, isolate loopback traffic and alternate executable order. For L4, keep one stream busy among 1, 32, 128 and 256 open streams. Record process CPU time, p95 reply latency, resident memory and cancellation time. For the IP path, measure both small packets and near-MTU packets. If either build drops packets, report the missing count and repeat at a smaller window before comparing throughput. Record future QUIC release hints separately from actual sends. A controller that never supplies future times cannot demonstrate the pacing behavior.

Measure L4 setup and steady traffic separately. For setup, record time to first byte on fresh connections. For steady traffic, warm up each TLS connection to the same destination, then time the same total bytes over one and four connections. Verify every response size. Measure small requests during bulk transfers and count timeouts as losses.

## Linux release archives

A manual run of the Release workflow builds the Linux archives without publishing them. Pushes that change the release workflow, its packaging script or the cross build configuration also exercise this path. For each target, `scripts/package-linux.sh` unpacks the archive, checks the SHA-256 digest, rejects a dynamic ELF interpreter and runs `version` and `--help`. Foreign binaries run under QEMU user-mode emulation. Only a version tag matching `Cargo.toml` can publish. It must pass both the build matrix and CI.

To check a downloaded archive on a compatible Linux host, place it in a new directory with `SHA256SUMS`. For example, for the full x86-64 package run the following commands. Substitute the release version as needed.

```sh
sha256sum --check --ignore-missing SHA256SUMS &&
  tar xzf usque-rs-x86_64-linux-musl-v0.3.0.tar.gz &&
  ./usque-rs version
```

The checksum verifies the archive against the supplied list. Use the isolated kernel tests below to verify the network path. Pass the unpacked program to `--client` for the echo test. These tests do not measure performance on physical routers.

## Real Linux TUN without a WARP account

Use a trusted checkout on a machine with Python 3, iproute2, util-linux, the standard `kill` command, `/dev/net/tun` and permission to create a network namespace. Run the script from a normal shell. It builds the tests as your user. It uses sudo for the four kernel tests if needed. These executables run with elevated privileges, including any external client explicitly supplied.

```sh
python3 scripts/check_linux.py
python3 scripts/check_linux.py --release --rounds 512
python3 scripts/check_linux.py --release --rounds 512 --client /path/to/trusted/usque
```

Each test starts with a new network namespace. The only initial link is loopback. The test fails on a missing prerequisite or missing test executable. Nothing needs to be registered, and the tests use no production configuration.

1. Test native MTU handling on small, standard and jumbo interfaces.
2. Launch the Rust CLI with automatic setup. Check dual-stack, IPv4-only and IPv6-only addresses, link MTU, link state, absence of a default route, SIGTERM and the opt-in persistent device. Remove the test device.
3. Lower the loopback MTU to 1500 after opening the QUIC socket. Verify that the handshake succeeds and PMTU discovery settles on a UDP payload of 1326–1472 bytes despite oversized probes.
4. Launch a client with `-I` against a local, pinned HTTP/3 peer. Configure the TUN inside the namespace and exchange sequenced UDP echoes over both IP families. Reject incorrect sizes, changed data, duplicates and missing replies. Each round sends 16 datagrams per size and family, after warm-up. The optional `--client` changes only this test. Go v5 can use the same generated SEC1 configuration.

For cross builds, `--prebuilt DIR` expects the Linux executables `bin` (Rust CLI), `lib` (library test binary) and `tunnel_mtu` (integration test binary) built together with all features. The script resolves them to absolute paths. The printed rate counts completed echoes per second. It includes the peer and generator and depends on the build profile. Compare like builds on a quiet host.

## Optional live checks

Only use a device you control. Use an unused loopback port for proxy tests. Keep the production service running separately. The [setup notes](../SETUP_NOTES.md) describe routing precautions for native TUN.

1. Run `doctor --offline --json`. On success, run `doctor --probe --require-pq --json` on a full build. Check pin verification, the hybrid group, CONNECT-IP, DNS and both WARP results separately.
2. For each proxy, test a name, numeric IPv4 and numeric IPv6 over HTTPS. Also check plain HTTP, simultaneous requests and failure with invalid local credentials. With `socks`, keep a UDP ASSOCIATE control connection open. Send real DNS requests with distinct IDs to IPv4, IPv6 and domain destinations. Repeat after the upstream idle timeout. An accepted association alone is insufficient.
3. For an isolated TUN test, keep the outer socket on the original uplink. Move only the new unconfigured TUN into a temporary network namespace. Assign the two provisioned addresses and routes there. Disable automatic IPv6 link-local traffic if measuring the first packet. Never replace the management host's default route.
4. Before any warm-up, send one UDP DNS query with no retries. Then repeat it and check HTTPS in both families. Repeat with `--always-reconnect`, waiting for CONNECT-IP before the first query.
5. To measure recovery, insert a loopback UDP relay only between the test client and its endpoint. Stop forwarding its current socket. Measure until a new session returns a valid DNS reply. Confirm traffic and file descriptor counts across repeated disruptions.
6. Stop only the test processes. Verify that temporary links and listeners are gone and that the original configuration, service and route are unchanged. Keep raw credentials and public IP addresses out of reports.

## Listener, UDP and L4 regression results

The changes through `dd2b345` were checked against `b26deb6`. The Linux VM had one vCPU. The full build passed 109 Linux tests, including the isolated kernel tests, and 106 macOS tests. The Unix low-descriptor test sets only the child process limit. With a soft limit of 24 and default listener settings, both old proxy modes exited in three runs per mode on each OS. Both revised modes resumed service in all 12 runs after the load was released. A separate test held pressure for 5.65 seconds and checked existing clients, termination, logging and recovery.

On a loopback-only network, 12 runs rotated the previous build, the revised build and a separate receive-buffer experiment. The table compares the first two. One stream exchanged 2,400 64-byte echoes after warm-up. The remaining streams stayed idle. Process CPU includes the H3 peer and the client. Each cell is the median across runs. The p95 columns use a per-run echo percentile.

| Open streams | CPU before, µs | CPU after, µs | p95 before, µs | p95 after, µs |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 61.2 | 58.6 | 91.0 | 80.7 |
| 32 | 68.3 | 63.2 | 99.8 | 79.8 |
| 128 | 93.9 | 72.0 | 147.3 | 89.8 |
| 256 | 121.7 | 85.3 | 162.5 | 110.4 |

The 256-stream process used 12,400 KiB resident memory after the change and 12,280 KiB before. Median time to remove the active stream entries after cancellation was 0.85 ms and 0.87 ms respectively. Those times exclude the final peer acknowledgment of transport resets.

With 16 in-flight 1,160-byte payloads, a separate userspace CONNECT-IP test returned 18,380 of 19,200 echoes before the change and all 19,200 after it. Both builds returned every 32-byte echo. At an eight-packet window both returned all 153,600 packets per payload size over 12 rounds. The smaller window avoids attributing a wait for missing echoes to CPU or throughput. These tests run with an in-process H3 peer and do not measure the public network.

The locked CUBIC controller generated no future release hints in those tests. A rate-limited BBR2 test on the revised build recorded 13,583 future hints and zero early writes over four rounds. It incurred additional timer work. CUBIC remains the default. On the live path both controllers passed pinned hybrid handshakes, tunneled DNS and HTTPS over both inner families. The outer path used IPv4.

## Live comparison after the fixes

The full static x86-64 musl build at `dd2b345` and the Go v5.0.0 release alternated for five rounds per path on the same VM using the download method below. All 60 transfers returned HTTP 200 with the requested byte count. The table gives medians. CPU time and RSS are single-connection samples.

| Path | Client | One connection, Mbps | Four total, Mbps | CPU, ms | RSS, KiB |
| --- | --- | ---: | ---: | ---: | ---: |
| Native TUN | Go v5 | 119.38 | 82.91 | 138.39 | 20,864 |
| Native TUN | Rust full | 157.16 | 112.28 | 83.37 | 6,408 |
| L4 SOCKS5 | Go v5 | 152.55 | 125.49 | 74.91 | 18,108 |
| L4 SOCKS5 | Rust full | 148.20 | 121.34 | 60.94 | 8,500 |
| IP SOCKS5 | Go v5 | 96.56 | 58.81 | 170.67 | 22,032 |
| IP SOCKS5 | Rust full | 106.22 | 117.74 | 97.39 | 7,176 |

L4 download rates were close, with Go ahead in these trials. Median warm HTTPS times on TUN were 7.90 ms for Rust and 8.00 ms for Go. The Rust build recovered from all 20 controlled TUN outages, taking a median of 2.80 s and a maximum of 2.90 s. The descriptor count stayed at 12. Three separate L4 outages permitted subsequent new dials.

A separate UDP comparison warmed each SOCKS proxy with a successful HTTPS request. The test then checked ten DNS responses per implementation across the default and 500 ms expiry profiles and each single-family profile. Rust returned 10 of 10. Go returned 0 of 10, with seven network-unreachable and three bind errors on this host. Both Rust revisions returned 10 of 10 in a separate low-rate comparison. The burst tests exercise a different failure mode.

The earlier comparison below used the same host at a different time. Avoid comparing absolute speeds between runs.

## Earlier reference measurements

The following is one independent comparison on a shared Debian 13 x86-64 VM with one virtual CPU and about 1 GiB of RAM. The outer path used IPv4 and both inner families worked. The reference clients were the [Go v5.0.0 release](https://github.com/Diniboy1123/usque/releases/tag/v5.0.0), the [original Rust revision](https://github.com/imYangliu/usque-rs/tree/1b808bb) built for GNU/Linux, and a full static x86-64 musl build at `e32a79e`. The tests and documentation up to `b26deb6` used that same release code. The original Rust build needed a key encoding conversion. All clients used the same device identity.

Five rounds rotated the client order. Each transfer used HTTPS over HTTP/1.1 to the Cloudflare speed test download endpoint. Each trial transferred 4 MiB, either on one connection or across four parallel connections. The timer included curl startup and TLS. Only HTTP 200 responses with the exact requested byte count qualified. All 70 transfers passed. Values below are medians. CPU is client process time per transfer. RSS is the post-transfer sample, in KiB. Only the single-connection trials contribute to the last two columns.

| Path | Client | One connection, Mbps | Four total, Mbps | CPU, ms | RSS, KiB |
| --- | --- | ---: | ---: | ---: | ---: |
| Native TUN | Original Rust | 144.08 | 91.15 | 97.664 | 7,904 |
| Native TUN | Go v5 | 114.15 | 90.89 | 127.697 | 18,900 |
| Native TUN | Rust full | 156.48 | 122.91 | 82.895 | 6,276 |
| L4 SOCKS5 | Go v5 | 158.17 | 119.05 | 72.681 | 18,004 |
| L4 SOCKS5 | Rust full | 157.34 | 138.07 | 62.694 | 8,476 |
| IP SOCKS5 | Go v5 | 86.67 | 50.34 | 166.515 | 20,848 |
| IP SOCKS5 | Rust full | 111.45 | 137.52 | 92.535 | 7,184 |

L4 used the system resolver. IP SOCKS5 used tunneled DNS and immediate connection. TUN used a fixed destination IP for the download. Proxy requests used the destination name. Compare clients within a path. These are short public-network samples. The Go IP SOCKS5 parallel trials ranged from 11.50 to 97.95 Mbps. Capacity and speedup will vary with routing, load and the remote service.

- **Warm TUN latency.** Ten HTTPS GETs per round reused one TLS connection after one warm-up GET. Median and nearest-rank p95 were 8.41 and 9.48 ms for Rust, 8.02 and 8.91 ms for Go. Across 60 UDP DNS queries per client, medians were 5.76 and 5.84 ms. There was no clear latency advantage.
- **First packet.** One no-retry DNS query on a fresh on-demand TUN succeeded in 5/5 trials for each Rust build and 0/5 for Go. The second query and both HTTPS probes succeeded in every trial. With immediate connection and an explicit readiness wait, the new Rust and Go builds both passed 5/5.
- **UDP ASSOCIATE.** Both clients passed a preliminary HTTPS request. Four DNS datagrams tested IPv4, IPv6, domain lookup and a repeat after 800 ms. Rust returned 4/4 in both the default and 500 ms idle-timeout runs. Go returned 0/4 in each run, logging unreachable-network and local-bind errors. This result is specific to the tested setup.
- **MTU.** At a fixed 1350-byte outer UDP limit, both IP families passed 1280 and 1304 bytes. A 1305-byte IP packet produced an ICMP error reporting 1304. The native link MTU was 1500.
- **Reconnect.** With a 2 s idle timeout, 500 ms keepalive and 200 ms initial retry delay, 20/20 controlled outages recovered. Median time to a successful DNS reply was 2.79 s, maximum 2.95 s. The open descriptor count stayed at 12. Three separate L4 session failures also allowed a new request. Active TCP streams cannot survive losing their transport.

An additional isolated IPv4 benchmark used a local echo peer and a Python sender, 8192 UDP round trips per trial and 16 outstanding datagrams. The peer, sender and client shared one vCPU. Median rates over five trials for 32-byte and 1160-byte payloads were 39,375 and 20,487 echoes/s for Rust, 32,696 and 17,245 for Go and 16,838 and 14,657 for the original Rust build. No missing echoes were recorded. The repository's dual-stack smoke test uses a different sender. Its rates are a separate series.

Generated P-256 and P-384 credentials were also converted from PKCS#8 via the Rust export command. Each export retained the public key and an unknown JSON field, used mode 0600 and passed the dual-stack echo test with the Go v5 executable.

The native Linux tests also passed for static ARM64 and ARMv7 hard-float clients under QEMU user-mode emulation. That earlier run did not cover physical ARM performance, an IPv6 outer path, remote enrollment, installation on OpenWrt or a hosted release build.
