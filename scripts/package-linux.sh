#!/usr/bin/env bash
# Run from the project root after a release build. Only the packaged, extracted
# executable is run so we also exercise file selection and permissions.
set -euo pipefail

target=$1
artifact=$2
version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["package"]["version"])')
if [[ ${GITHUB_REF_TYPE:-} == tag && ${GITHUB_REF_NAME:-} != "v$version" ]]; then
    echo "Expected tag v$version for this Cargo.toml" >&2
    exit 1
fi

case "$target" in
    x86_64-*) runner=() ;;
    aarch64-*) runner=(qemu-aarch64 -cpu cortex-a53) ;;
    armv7-*) runner=(qemu-arm -cpu cortex-a7) ;;
    arm-*) runner=(qemu-arm -cpu arm1176) ;;
    armv5te-*) runner=(qemu-arm -cpu arm926) ;;
    mipsel-*) runner=(qemu-mipsel -cpu 24Kc) ;;
    *) echo "Unsupported target $target" >&2; exit 1 ;;
esac

mkdir -p dist
archive="$artifact-v$version.tar.gz"
tar czf "dist/$archive" LICENSE.md README.md SETUP_NOTES.md docs/validation.md \
    -C "target/$target/release" usque-rs
cd dist
sha256sum "$archive" > "$archive.sha256"
sha256sum --strict -c "$archive.sha256"

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
tar xzf "$archive" -C "$scratch"
bin="$scratch/usque-rs"
test -x "$bin"
if readelf -l "$bin" | grep 'INTERP'; then
    echo 'Unexpected dynamic interpreter in static build' >&2
    exit 1
fi
test "$("${runner[@]}" "$bin" version)" = "usque-rs $version"
commands=$("${runner[@]}" "$bin" --help)
grep -Eq '^  nativetun ' <<< "$commands"
case "$artifact" in
    *-tun)
        if grep -Eq '^  (register|socks|l4-socks) ' <<< "$commands"; then
            echo "Unexpected proxy or registration support in TUN-only archive" >&2
            exit 1
        fi
        ;;
    *)
        grep -Eq '^  register ' <<< "$commands"
        grep -Eq '^  l4-socks ' <<< "$commands"
        if [[ $target == x86_64-* || $target == aarch64-* ]]; then
            grep -Eq '^  socks ' <<< "$commands"
        fi
        ;;
esac
