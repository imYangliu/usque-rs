# Setup and operations

The proxy commands and `doctor` run without root. Native TUN requires elevated privileges. The isolated Linux kernel tests require Linux TUN support. Keep the device file private. Use a separate client directory for experiments.

## Build

On Debian or Ubuntu, install a Rust toolchain with Cargo, then install the native build dependencies. The minimum CMake version is 3.22. Clang supplies the headers and libclang used by bindgen.

```sh
sudo apt-get update
sudo apt-get install build-essential cmake ninja-build perl pkg-config golang-go clang libclang-dev nasm
cargo build --locked --release --all-features
```

On macOS, use Xcode Command Line Tools, CMake, Ninja and a Rust toolchain. If bindgen cannot find libclang, set `LIBCLANG_PATH` to the directory containing your toolchain's libclang.

On Windows, build with the MSVC Rust toolchain from an x64 Visual Studio developer shell with the C++ tools and Windows SDK. Make CMake, Ninja, NASM, Perl and LLVM available. Set `$env:CMAKE_GENERATOR = "Ninja"` and `$env:LIBCLANG_PATH = "C:\Program Files\LLVM\bin"` in PowerShell. Run `cargo build --locked --release --all-features`. See the [build choices](README.md#choose-a-build) for smaller binaries.

Linux musl builds target static deployment. The release workflow builds full and TUN-only binaries for x86-64 and AArch64. Smaller router targets retain the default feature set. Choose the ABI that matches the firmware, including its floating-point ABI. ARMv7 uses hard float. The other two 32-bit ARM archives use soft float. MIPSel is little-endian. A static binary still needs a compatible CPU, kernel and TUN driver.

When using the macOS-hosted GCC 15.2 ARMv7 musl hard-float toolchain, its C++ runtime may reference `__sync_add_and_fetch_4` after Rust has already selected compiler builtins. For that specific link error, after configuring the ARM cross compiler and sysroot, use the following link order. It selects libgcc's ARM atomic operations before the competing runtime object.

```sh
cargo rustc --locked --release --bin usque-rs --target armv7-unknown-linux-musleabihf -- \
  -l gcc -C link-arg=-Wl,-u,__sync_add_and_fetch_4
```

## First run

1. If a Go device configuration is available, copy it securely to a directory readable only by the service user. Use `chmod 600 config.json`. You can also use the existing file in place with `-c`.
2. If you need a new device, run `usque-rs register` with the registration feature enabled. Review the service terms in the prompt. A gateway with a TUN-only binary can use a configuration provisioned on another trusted machine.
3. Run `usque-rs -c config.json doctor --offline`, then `usque-rs -c config.json doctor --require-pq`. The second command opens a real connection. With the netstack feature, add `--probe` for a live DNS and dual-stack HTTPS check.
4. Try a proxy on an unused loopback port before changing any router policy. For instance, `usque-rs -c config.json socks -b 127.0.0.1 -p 1081` works alongside a different listener on port 1080.
5. Use `export -o go.json` for the reverse migration from a Rust PKCS#8 device. A successful export does not change the remote device. Keep the original file until you verify the replacement.

## Selecting the outer transport

HTTP/3 uses UDP by default. If the uplink only allows TCP, try HTTP/2 explicitly. Run the check with the same outer address family and port as the intended service.

```sh
usque-rs -c config.json doctor --http2 --json
usque-rs -c config.json doctor --http2 --probe --json  # netstack
usque-rs -c config.json nativetun --http2 --always-reconnect
```

All builds include HTTP/2. The same flag works on all four proxy commands. The client connects to `endpoint_h2_v4` or its default `162.159.198.2`. For outer IPv6, `--http2 -6` requires `endpoint_h2_v6`. Use a bare IP address in either field. Set the TCP port with `-P` (default 443) and override SNI with `-s` only when required. Keep the selected TCP endpoint reachable via the original uplink.

HTTP/2 requires ALPN `h2` and the enrollment SPKI. Both transports support `--require-pq`, keepalive and idle timeout. HTTP/2 sends PING after an idle period and counts a PONG as activity. Set `-k 0` to disable PING. TCP handles outer segmentation and congestion control. The flags `--max-udp-payload`, `--no-pmtud` and `--congestion-control` affect only HTTP/3. For HTTP/2 the inner MTU sets the outbound IP limit.

## Native TUN on Linux

Check that `/dev/net/tun` exists and the process has the required network administration capability. Pick a free interface name. The following example uses outer IPv4 and only enables inner IPv6.

```sh
sudo ./usque-rs -c config.json nativetun -n warp6 -F -m 1280 --always-reconnect
```

In another terminal use `ip -brief address show dev warp6` and `ip -6 route show dev warp6`. The client sets the interface state, configured addresses and MTU using netlink. It installs no default route or DNS settings. The kernel may add routes for the assigned interface addresses.

To test only one IPv6 destination, first check that there is no existing route for the same prefix. Run the removal command only after your own addition succeeds.

```sh
ip -6 route show exact 2606:4700:4700::1111/128
sudo ip -6 route add 2606:4700:4700::1111/128 dev warp6
curl --noproxy '*' --max-time 10 'https://[2606:4700:4700::1111]/cdn-cgi/trace'
sudo ip -6 route del 2606:4700:4700::1111/128 dev warp6
```

Keep a route to the outer MASQUE endpoint via the original uplink. Protect management and SSH paths before adding wider routes. A separate routing table or network namespace is a useful staging area. Leave `--persist` off for temporary tests. A persistent interface remains after exit and requires explicit cleanup. With `-I` or `--no-iproute2`, configure link state, addresses, MTU and routing yourself. Use the same MTU on the link and command line.

The default is on-demand connection. The first packet is held during setup within the connection deadline. `--always-reconnect` dials immediately and keeps reconnecting while idle. Backoff starts at `--reconnect-delay` with a 50 ms floor, grows exponentially up to the larger of 30 seconds and the configured delay, and resets after received traffic or a stable session.

## Native TUN on macOS

Run as root with `sudo`. The kernel selects a free `utunN` when you omit `-n` or pass `-n utun`. Use `-n utun7` only if that number is free. Read the actual name from the startup log.

```sh
sudo ./usque-rs -c config.json nativetun --always-reconnect
```

The client uses `/sbin/ifconfig` to set the enabled addresses (IPv4 /32, IPv6 /128), MTU and link state. In another terminal, substitute your actual interface below. Check the current path first. Skip the test if a host route already exists or this destination carries management, DNS or outer tunnel traffic. Run the probe and removal only if the addition succeeds.

```sh
ifconfig utun7
route -n get 1.1.1.1
sudo route add -host 1.1.1.1 -interface utun7
curl --noproxy '*' --max-time 10 https://1.1.1.1/cdn-cgi/trace
sudo route delete -host 1.1.1.1 -interface utun7
```

## Native TUN on Windows

Use an Administrator PowerShell window. Obtain the signed [Wintun archive](https://www.wintun.net/) and select `wintun.dll` for the executable architecture. Supply a trusted file with `--wintun-dll`, or place it beside `usque-rs.exe` or in a trusted absolute directory on `PATH`. The executable directory takes priority over `PATH`.

```powershell
.\usque-rs.exe -c config.json nativetun --wintun-dll C:\Tools\Wintun\wintun.dll --always-reconnect
```

Use a dedicated, free adapter name. The default is `usque`. `-n "My VPN"` also works. Names must contain 1–64 characters and cannot be numeric indices or contain quotes, controls, `=` or outer whitespace. The client uses [netsh](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface) with `store=active` for enabled addresses and MTUs. Setting a static address can replace prior IPv4 settings. The client stops before this step if the adapter has an IPv4 gateway or the gateway check fails. Use `-I` to retain manual settings.

In another elevated window, check for an existing /32 route and choose an unused destination that is separate from DNS, management and the outer endpoint. Use the logged adapter name. Remove only the route you successfully added.

```powershell
Get-NetIPAddress -InterfaceAlias usque
Get-NetIPInterface -InterfaceAlias usque
Get-NetRoute -DestinationPrefix 1.1.1.1/32 -ErrorAction SilentlyContinue
netsh interface ipv4 add route 1.1.1.1/32 usque store=active
curl.exe --noproxy "*" --max-time 10 https://1.1.1.1/cdn-cgi/trace
netsh interface ipv4 delete route 1.1.1.1/32 usque store=active
```

On both platforms, `-I`, `--no-iproute2` and `--no-auto-config` open the device without assigning addresses, changing MTU or running configuration commands. Set the same MTU manually. `-F` disables inner IPv4 and `-S` disables inner IPv6. Neither platform accepts `--persist`. The client does not install default routes or set DNS. The OS may create connected routes for local addresses. Stop the client with Ctrl+C.

## OpenWrt IPv6 gateway

This adapts the original IPv6-only gateway example. The IPv4 uplink continues to carry QUIC. Verify TUN support and install `kmod-tun` with the package manager for the firmware. Test the binary and configuration manually first. Place them under `/root/usque` with permissions 0700 on the directory and binary, and 0600 on the configuration.

The following procd example belongs in `/etc/init.d/usque-rs`.

```sh
#!/bin/sh /etc/rc.common

USE_PROCD=1
START=95

start_service() {
    procd_open_instance
    procd_set_param command /root/usque/usque-rs -c /root/usque/config.json \
        nativetun -n warp6 -F -m 1280 --always-reconnect
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_set_param respawn
    procd_close_instance
}
```

Make the init script executable. Start it, check `logread -e usque` and confirm that `warp6` has its IPv6 address before enabling startup at boot.

In LuCI, add an unmanaged interface for `warp6` and use a firewall zone with only the forwarding you intend. A single assigned /128 cannot be delegated as a LAN prefix. The original gateway used IPv6 masquerading on its egress zone and router advertisements on the LAN. Check the current firewall and existing IPv6 prefix delegation before adopting those settings. Test a single destination first, then choose the route metric and prefixes for your network. Preserve native IPv4 and the management path. Remove any routes and LAN advertisements added for this setup before disabling the service.

## Hooks

Supply an executable path with `--on-connect` or `--on-disconnect`. The client invokes it directly without arguments or an intervening shell. Use absolute paths and restrict write access to hook files. Each process gets a fixed PATH, closed stdin and up to five seconds to finish.

| Variable | Value |
| --- | --- |
| `USQUE_EVENT` | `connect` or `disconnect` |
| `USQUE_MODE` | The proxy or TUN command |
| `USQUE_IFACE` | Native interface name, empty in proxy modes |
| `USQUE_IPV4`, `USQUE_IPV6` | Configured inner addresses, empty for disabled families |
| `USQUE_ENDPOINT` | Outer UDP address and port |
| `USQUE_TARGET` | Selected destination IP and port for L4 streams only |

IP hooks run in session order. A slow connect hook delays the first packet, so keep it short. L4 hooks use a separate bounded queue and reserve disconnect capacity before publishing each connect event. A full queue skips the pair and emits a warning. Forced termination may prevent a disconnect event. Avoid logging credentials or full application URLs from a hook.

## Userspace TCP memory

For many simultaneous TCP connections on a memory-constrained host, try `usque-rs socks --tcp-buffers compact` or `usque-rs http-proxy --tcp-buffers compact`. This setting also applies to TCP sockets opened by the userspace resolver. L4 and native TUN modes do not use these buffers.

| TCP profile | Receive per socket | Send per socket | Capacity for 128 sockets |
| --- | ---: | ---: | ---: |
| `standard` (default) | 128 KiB | 64 KiB | 24 MiB |
| `compact` | 32 KiB | 16 KiB | 6 MiB |

Resident memory depends on pages touched, TLS, QUIC, queued data and the allocator. Compare both profiles after transferring the same data in both directions. Check one large transfer and a concurrent workload. Switch back to `--tcp-buffers standard` if throughput drops.

## Userspace counters

The IP proxies log one aggregate `netstack` line every 30 seconds by default and at exit. Set `--stats-period 0` to suppress periodic output. The counters cover the lifetime of the virtual interface across reconnects. They contain no client addresses, target names, credentials or packet contents.

| Field | What it measures |
| --- | --- |
| `udp_sent` | SOCKS UDP datagrams accepted by the virtual socket. Delivery to the remote application still depends on the tunnel and network. |
| `udp_coalesced` | Datagrams that shared an existing lookup for the same destination. |
| `udp_dns_queued` | New destinations queued when all four lookup slots were occupied. |
| `udp_pending_full` | Datagrams discarded at the 64-packet DNS backlog limit. |
| `udp_dns_failed` | Datagrams lost because the group timed out, resolution failed or no usable address was available. Waiting for a slot counts against the DNS deadline. |
| `udp_invalid`, `udp_rejected_peer` | Invalid or fragmented SOCKS headers, and packets rejected by client or upstream address checks. |
| `udp_too_large` | Payloads exceeding the inner MTU after IP and UDP headers. At MTU 1280 the UDP payload budget is 1252 bytes over IPv4 and 1232 over IPv6. |
| `udp_send_timeout`, `udp_send_failed` | Datagrams that exceeded the one-second send budget or failed on every eligible candidate. A resolved group shares that budget. |
| `device_queue_full` | Mandatory replies dropped when the virtual device's 64-packet transmit queue was full. Ordinary sends receive backpressure. This count covers the entire virtual interface. |

These totals describe different stages. For example, a datagram can share a lookup and later be sent or dropped. The separate `tunnel` line reports per-session transport and inner IP statistics, with loss and PMTU details for QUIC. Kernel socket drops, network loss and missing remote replies need independent end-to-end checks.

## Troubleshooting

| Observation | Next check |
| --- | --- |
| Offline validation fails | Check the JSON file, device key encoding, PEM endpoint key and configured address families. |
| Pin validation fails | Check whether the configuration belongs to the endpoint. Verify the enrollment before rotating any key. |
| QUIC handshake times out | Check the selected outer family, UDP port, permitted egress and return route. |
| HTTP/2 handshake fails | Check the TCP port, HTTP/2 endpoint address, SNI, pin and ALPN. A successful TCP dial alone does not verify CONNECT-IP. |
| CONNECT-IP works but a proxy request fails | Verify the DNS mode and test a numeric target. Check authentication, UDP support and inner address families. |
| File descriptor warning or listener retry | Check the process soft limit and actual open descriptors. Reduce `--max-connections` or allocate enough descriptors for clients, UDP sockets and the runtime. The estimate includes headroom and does not change the OS limit. |
| L4 returns 503 during session rotation | Check for long-lived streams on draining sessions. New dials can resume after one drains. Existing streams stay on their original session. |
| Large packets fail | Start at inner MTU 1280 and inspect the maximum inner datagram reported by `doctor`. Check ICMP delivery and the path MTU. |
| `CONFIG.pending` exists | Preserve it and follow the [enrollment recovery steps](README.md#inspect-and-manage-a-device). |

For repeatable tests with local QUIC and HTTP/2 peers and no external account, follow [validation](docs/validation.md).
