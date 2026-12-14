# How to validate a build

## Local checks

From a clean checkout, start with the locked dependency graph. The unit and CLI integration tests use generated credentials and local peers. No WARP device, terms acceptance or registration is needed.

```sh
cargo fmt --all --check
cargo clippy --locked --all-features --all-targets -- -D warnings
cargo test --locked
cargo test --locked --no-default-features
cargo test --locked --all-features
cargo +1.88.0 check --locked --all-features --all-targets
```

The test suite covers SEC1 and PKCS#8 keys, atomic exports, interrupted enrollment, pin mismatch, strict hybrid key exchange, missing HTTP/3 DATAGRAM support, packet bounds, stream cancellation, proxy authentication, dual-stack selection, DNS and UDP associations. A local HTTP fixture checks request bodies and recovery after failed updates. It cannot establish that a remote registration API will accept a request.

## Real Linux TUN without a WARP account

Use a trusted checkout on a machine with Python 3, iproute2, util-linux, the standard `kill` command, `/dev/net/tun` and permission to create a network namespace. Run the script from a normal shell. It builds the tests as your user. It uses sudo for the three kernel tests if needed. These executables run with elevated privileges, including any external client explicitly supplied.

```sh
python3 scripts/check_linux.py
python3 scripts/check_linux.py --release --rounds 512
python3 scripts/check_linux.py --release --rounds 512 --client /path/to/trusted/usque
```

Each test starts with a new network namespace. The only initial link is loopback. The test fails on a missing prerequisite or missing test executable. Nothing needs to be registered, and the tests use no production configuration.

1. Test native MTU handling on small, standard and jumbo interfaces.
2. Launch the Rust CLI with automatic setup. Check dual-stack, IPv4-only and IPv6-only addresses, link MTU, link state, absence of a default route, SIGTERM and the opt-in persistent device. Remove the test device.
3. Launch a client with `-I` against a local, pinned HTTP/3 peer. Configure the TUN inside the namespace and exchange sequenced UDP echoes over both IP families. Reject incorrect sizes, changed data, duplicates and missing replies. Each round sends 16 datagrams per size and family, after warm-up. The optional `--client` changes only this test. Go v5 can use the same generated SEC1 configuration.

For cross builds, `--prebuilt DIR` expects the Linux executables `bin` (Rust CLI), `lib` (library test binary) and `tunnel_mtu` (integration test binary) built together with all features. The script resolves them to absolute paths. The printed rate counts completed echoes per second. It includes the peer and generator and depends on the build profile. Compare like builds on a quiet host.

## Optional live checks

Only use a device you control. Use an unused loopback port for proxy tests. Keep the production service running separately. The [setup notes](../SETUP_NOTES.md) describe routing precautions for native TUN.

1. Run `doctor --offline --json`. On success, run `doctor --probe --require-pq --json` on a full build. Check pin verification, the hybrid group, CONNECT-IP, DNS and both WARP results separately.
2. For each proxy, test a name, numeric IPv4 and numeric IPv6 over HTTPS. Also check plain HTTP, simultaneous requests and failure with invalid local credentials. With `socks`, keep a UDP ASSOCIATE control connection open. Send real DNS requests with distinct IDs to IPv4, IPv6 and domain destinations. Repeat after the upstream idle timeout. An accepted association alone is insufficient.
3. For an isolated TUN test, keep the outer socket on the original uplink. Move only the new unconfigured TUN into a temporary network namespace. Assign the two provisioned addresses and routes there. Disable automatic IPv6 link-local traffic if measuring the first packet. Never replace the management host's default route.
4. Before any warm-up, send one UDP DNS query with no retries. Then repeat it and check HTTPS in both families. Repeat with `--always-reconnect`, waiting for CONNECT-IP before the first query.
5. To measure recovery, insert a loopback UDP relay only between the test client and its endpoint. Stop forwarding its current socket. Measure until a new session returns a valid DNS reply. Confirm traffic and file descriptor counts across repeated disruptions.
6. Stop only the test processes. Verify that temporary links and listeners are gone and that the original configuration, service and route are unchanged. Keep raw credentials and public IP addresses out of reports.

## Reference measurements

The following is one independent comparison on a shared Debian 13 x86-64 VM with one virtual CPU and about 1 GiB of RAM. The outer path used IPv4 and both inner families worked. The reference clients were the [Go v5.0.0 release](https://github.com/Diniboy1123/usque/releases/tag/v5.0.0), the [original Rust revision](https://github.com/imYangliu/usque-rs/tree/1b808bb) built for GNU/Linux, and a full static x86-64 musl build at `e32a79e`. Later Linux test and documentation changes did not affect the release code. The original Rust build needed a key encoding conversion. All clients used the same device identity.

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

The native Linux tests also passed for static ARM64 and ARMv7 hard-float clients under QEMU user-mode emulation. No physical ARM performance, live IPv6 outer path, remote enrollment, OpenWrt installation or hosted release job was tested.
