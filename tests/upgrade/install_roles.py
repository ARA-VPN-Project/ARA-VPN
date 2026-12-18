#!/usr/bin/env python3
"""Offline role preview and cancellation tests. No apt, network or root."""
import os
from pathlib import Path
import subprocess
import tempfile

INSTALL = Path(__file__).resolve().parents[2] / "release" / "install.sh"
ARGS = ["https://release.example/ara", "0.1.5", "0" * 64]


def run(*args, keys=None, success=True):
    with tempfile.TemporaryDirectory() as path:
        # Only cat is needed for here-docs. Real installer tools are unavailable.
        (Path(path) / "cat").symlink_to("/bin/cat")
        master, slave = os.openpty() if keys is not None else (None, None)
        try:
            if master is not None:
                os.write(master, keys.encode())
            p = subprocess.run(
                ["/bin/sh", str(INSTALL), *args],
                stdin=slave if slave is not None else subprocess.DEVNULL,
                env={"PATH": path}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                timeout=5, text=True,
            )
        finally:
            if master is not None:
                os.close(master)
                os.close(slave)
        assert p.returncode == (0 if success else 1), p.stdout
        assert "not found" not in p.stdout, p.stdout
        return p.stdout


def main():
    choices = {
        "server": "ara-engine ara-edge ara-control",
        "exit": "ara-engine",
        "control": "ara-control",
        "client": "ara-engine ara",
        "ingress": "ara-engine ara ara-edge",
        "exit-site": "ara-engine ara",
    }
    for i, (role, packages) in enumerate(choices.items(), 1):
        for result in (run("--dry-run", role), run("--dry-run", keys=f"{i}\n")):
            assert f"Role = {role}\n" in result and f"Packages = {packages}\n" in result
            assert "Mode = --check" in result
        assert "Mode = --apply" in run("--dry-run", role, "--apply")
    assert "ara site" in run("--dry-run", "exit-site")
    assert "Packages = ara-engine ara ara-edge\n" in run("--dry-run", "edge")
    for role, packages in (("control", "ara-engine ara ara-control"), ("server", "ara-engine ara ara-edge ara-control")):
        assert f"Packages = {packages}\n" in run("--dry-run", role, "--setup-panel")
    run("--dry-run", "exit", "--setup-panel", success=False)
    run("--dry-run", "unknown", success=False)
    run("--dry-run", keys="99\n", success=False)
    run(*ARGS, success=False)
    run("http://release.example", *ARGS[1:], "exit", success=False)
    run(*ARGS, keys="\n")
    assert "Confirm installation" in run(*ARGS, "menu", "--apply", keys="2\nn\n")
    print("OK: offline role previews, legacy package sets and cancellation")


if __name__ == "__main__":
    main()
