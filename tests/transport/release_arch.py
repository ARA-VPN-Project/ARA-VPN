#!/usr/bin/env python3
"""Exercise verified release packages on an isolated Debian amd64 or arm64 test host."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess as sp
import sys
import tempfile


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def run(*args, **kwargs):
    return sp.check_output(args, timeout=360, stderr=sp.PIPE, text=True, **kwargs)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verified_payload(arch, version, inventory):
    helper = "usr/lib/ara/ara-service-update"
    control_helper = "usr/lib/ara/control/ara-service-update"
    programs = {
        "ara": ("usr/bin/ara", "usr/bin/ara-agent"),
        "ara-control": ("usr/bin/ara-control", control_helper),
        "ara-edge": ("usr/bin/ara-edge", "usr/bin/ara-testpoint"),
        "ara-engine": ("usr/lib/ara/sing-box", helper),
    }
    suffix = f"_{version}_{arch}.deb:"
    # Previously published packages predate the optional host controller.
    if "ara-engine" + suffix + "usr/bin/ara-backbone" in inventory:
        programs["ara-engine"] += ("usr/bin/ara-backbone",)
    labels = {package + suffix + path: path for package, paths in programs.items() for path in paths}
    require(set(labels) == {key for key in inventory if suffix in key}, f"{arch} binary inventory")
    payload = {path: inventory[key] for key, path in labels.items()}
    require(payload[helper] == payload[control_helper], f"{arch} helper copies differ")
    return payload


def test(arch, emulator, version, dist, inventory, root):
    root.mkdir()
    packages = ("ara", "ara-control", "ara-edge", "ara-engine")
    run("sha256sum", "--check", "SHA256SUMS-" + arch, cwd=dist)
    for name in packages:
        package = dist / f"{name}_{version}_{arch}.deb"
        for field, value in (("Package", name), ("Version", version), ("Architecture", arch)):
            require(run("dpkg-deb", "-f", package, field).strip() == value, package.name)
        run("dpkg-deb", "-x", package, root)
    prefix = []
    if emulator:
        path = shutil.which(emulator)
        require(path is not None, f"Missing {emulator}")
        prefix = [path, "-cpu", "cortex-a7" if arch == "armhf" else "max"]
    payload = verified_payload(arch, version, inventory)
    require(("usr/bin/ara-backbone" in payload) == (root / "usr/bin/ara-backbone").exists(),
            "standby daemon must match the published binary inventory")
    for rel, expected in payload.items():
        binary = root / rel
        require(binary.resolve().is_relative_to(root) and digest(binary) == expected, rel)
        if binary.name == "ara-service-update":
            # Run both copies without dpkg privileges. Neither may act as
            # a general command or start a service outside postinst.
            p = sp.run([*prefix, binary], timeout=45, capture_output=True,
                       env=dict(os.environ, GOMAXPROCS="2"))
            require(p.returncode == 1 and b"requires package postinst" in p.stderr, rel)
            continue
        wrapper = root / binary.name
        wrapper.write_text("#!/bin/sh\nexport GOMAXPROCS=2\nexec " +
                           shlex.join(prefix + [str(binary)]) + ' "$@"\n')
        wrapper.chmod(0o700)
        if binary.name == "ara":
            require(version in run(wrapper, "version", "--json"), "CLI version")
        elif binary.name == "ara-backbone":
            require("WireGuard" in run(wrapper, "help"), "standby controller help")
            require((root / "lib/systemd/system/ara-backbone@.service").is_file(), "missing standby unit")
        elif binary.name == "sing-box":
            require("1.14.9" in run(wrapper, "version"), "Engine version")
        else:
            p = sp.run([wrapper, "-h"], timeout=45, capture_output=True)
            require(p.returncode in (0, 2) and len(p.stdout + p.stderr) > 10, rel)
    for role in ("server", "control", "client", "exit", "ingress", "exit-site", "edge"):
        run("sh", dist / "install.sh", "--dry-run", role)
    env = dict(os.environ, ARA_EDGE_BIN=str(root / "ara-edge"),
               ARA_TEST_SING_BOX_PATH=str(root / "sing-box"), ARA_TEST_PACKAGED="1")
    suite = Path(__file__).with_name("ingress_next.py")
    p = sp.run([sys.executable, "-I", suite], env=env, timeout=360, text=True,
               stdout=sp.PIPE, stderr=sp.STDOUT)
    print(arch, p.stdout, flush=True)
    require(p.returncode == 0 and p.stdout.count("PASS sing-") == 14 and
            "PASS Edge counted" in p.stdout, f"{arch} data path")
    print(f"{arch} {version} PASS (4 packages, {len(payload)} binaries, 7 roles, 14 transfers)", flush=True)


if __name__ == "__main__":
    require(len(sys.argv) == 2, "Usage: python3 tests/transport/release_arch.py DIST")
    require(os.geteuid() != 0, "Use a non-root test account")
    host = run("dpkg", "--print-architecture").strip()
    require(host in ("amd64", "arm64"), "Use a Debian amd64 or arm64 host")
    project = Path(__file__).resolve().parents[2]
    version = (project / "VERSION").read_text().strip()
    dist = Path(sys.argv[1]).resolve(strict=True)
    manifest = json.loads((project / "licenses/INVENTORY.json").read_text())
    inventory = {item["binary"]: item["sha256"] for item in manifest["binaries"]}
    require(len(inventory) == len(manifest["binaries"]), "Duplicate binary label")
    os.umask(0o077)
    emulators = {"amd64": "qemu-x86_64", "armhf": "qemu-arm", "arm64": "qemu-aarch64"}
    for arch in [host] + [arch for arch in emulators if arch != host]:
        emulator = None if arch == host else emulators[arch]
        with tempfile.TemporaryDirectory() as work:
            test(arch, emulator, version, dist, inventory, Path(work) / arch)
