#!/usr/bin/env python3
"""Run trusted TUN test programs in fresh Linux network namespaces."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent


def compile_tests(release):
    args = ["cargo", "test", "--all-features", "--locked", "--no-run", "--message-format=json"]
    if release:
        args.append("--release")
    records = subprocess.check_output(args, cwd=ROOT, text=True)
    files = {}
    for line in records.splitlines():
        record = json.loads(line)
        if record["reason"] != "compiler-artifact" or not record["executable"]:
            continue
        target = record["target"]
        path = Path(record["executable"])
        if target["name"] == "usque-rs" and not record["profile"]["test"]:
            files["bin"] = path
        if target["name"] == "usque_rs" and record["profile"]["test"]:
            files["lib"] = path
        if target["name"] == "tunnel_mtu":
            files["tunnel_mtu"] = path
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", action="store_true", help="build optimized test binaries")
    parser.add_argument("--client", type=Path, help="use an existing usque-rs or Go v5 executable for the echo test")
    parser.add_argument("--prebuilt", type=Path, help="directory with bin, lib and tunnel_mtu executables")
    parser.add_argument("--rounds", type=int, default=4, help="16 UDP echoes per round, 1–8192")
    args = parser.parse_args()
    if not sys.platform.startswith("linux"):
        parser.error("requires Linux with /dev/net/tun and iproute2")
    if not 1 <= args.rounds <= 8192:
        parser.error("rounds must be between 1 and 8192")
    if args.release and args.prebuilt:
        parser.error("choose --release or --prebuilt")
    if args.prebuilt:
        files = {name: args.prebuilt / name for name in ("bin", "lib", "tunnel_mtu")}
    else:
        files = compile_tests(args.release)
    files["echo"] = args.client or files.get("bin")
    for key in ("lib", "bin", "tunnel_mtu", "echo"):
        if not files.get(key) or not files[key].is_file() or not os.access(files[key], os.X_OK):
            parser.error(f"missing executable for {key}")
        files[key] = str(files[key].resolve())
    targets = [
        ("tunnel_mtu", "linux_tun_boundaries", None),
        ("lib", "tunnel::offline::linux_native_link", files["bin"]),
        ("lib", "transport::tests::linux_mtu_shrinks_after_socket_creation", None),
        ("lib", "tunnel::offline::linux_offline_echo", files["echo"]),
    ]
    prefix = [] if os.geteuid() == 0 else ["sudo"]
    prefix += ["unshare", "--net", "--"]
    for key, name, binary in targets:
        listing = subprocess.check_output([files[key], "--ignored", "--list"], text=True)
        if f"{name}: test" not in listing.splitlines():
            parser.error(f"missing test {name}")
        env = [] if not binary else ["env", f"USQUE_TEST_BIN={binary}",
                                     f"USQUE_BENCH_ROUNDS={args.rounds}"]
        subprocess.run(prefix + env + [files[key], "--ignored", "--exact", name, "--nocapture"],
                       check=True)


if __name__ == "__main__":
    main()
