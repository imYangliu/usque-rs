# Local patch for tun 0.7.22

Source is the [crates.io archive](https://crates.io/crates/tun/0.7.22) (WTFPL), SHA-256
`7904c94104239657089d14bccbf23fd6d363e30639ce49af21ef008a445baf97`.
Keep the upstream `src/` and `Cargo.toml.orig` as `Cargo.toml`, omitting dev dependencies
and example targets. Compare against the archive with `diff -ru tun-0.7.22/src vendor/tun/src`.

In `platform/{macos,windows}/device.rs`, only call `set_alias` or
`set_network_addresses_tuple` when the caller supplies an address. Otherwise
upstream unconditionally installs 10.0.0.1/24 on utun or 10.1.0.2/24 on Wintun,
even for IPv6-only and manually configured interfaces. Disabling macOS routing
alone still sets the alias. Linux and packet I/O are unchanged.

Before replacing this patch, verify both platforms can open an adapter with no
address, route, DNS or MTU configuration. Repeat the manual checks in
[validation](../../docs/validation.md) with `-I` and `-F`.
