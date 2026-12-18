#!/usr/bin/env python3
"""Seal an independently verified Debian release for the local ZIP publisher."""
import argparse
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import tempfile
import zipfile

Path = pathlib.Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("generation", type=int)
    parser.add_argument("--keys", type=Path, help="offline reseal only, not required for new releases")
    parser.add_argument("--timestamp-file", type=Path, help="dedicated timestamp seed for offline resealing")
    parser.add_argument("--tool", type=Path, help="path to the offline ara-release tool")
    for name in ("dist", "approved", "anchor", "signers"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    if bool(args.keys) != bool(args.tool) or (args.timestamp_file and not args.keys):
        parser.error("supply both --keys and --tool for offline resealing")
    version = args.version
    if not re.fullmatch(r"(0|[1-9][0-9]{0,7})([.](0|[1-9][0-9]{0,7})){2}", version):
        parser.error("expected a stable X.Y.Z release")
    if version == "0.1.4" and args.generation <= 3:
        parser.error("0.1.4 already shipped with generation 3")
    dist = args.dist.resolve()
    dest = args.approved.resolve() / version
    if dest.exists() or dest.is_symlink():
        parser.error("use an empty staging directory, never overwrite a release")
    manifest = (dist / "RELEASE-SHA256SUMS").read_bytes()
    subprocess.run(["ssh-keygen", "-Y", "verify", "-f", args.signers.resolve(strict=True),
                    "-I", "ara-vpn-release", "-n", "ara-vpn-release",
                    "-s", dist / "RELEASE-SHA256SUMS.sig"], input=manifest, check=True)
    digests = {}
    for line in manifest.decode().splitlines():
        digest, name = line.split("  ", 1)
        if name in digests or not re.fullmatch("[0-9a-f]{64}", digest):
            parser.error("invalid or duplicate digest")
        digests[name] = digest
    anchor = args.anchor.read_bytes()
    if hashlib.sha256(anchor).hexdigest() != digests.get("update-root.keys"):
        parser.error("signed release disagrees with trusted root")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent, prefix=".incoming-") as work:
        tmp = Path(work)
        staged = tmp / version
        staged.mkdir()
        packages = []
        for arch in ("amd64", "arm64", "armhf"):
            for comp in ("ara", "ara-engine", "ara-edge", "ara-control"):
                name = f"{comp}_{version}_{arch}.deb"
                src = dist / name
                if src.is_symlink() or not src.is_file() or not 0 < src.stat().st_size <= 48 << 20:
                    parser.error(f"missing or invalid {name}")
                data = src.read_bytes()
                if hashlib.sha256(data).hexdigest() != digests.get(name):
                    parser.error(f"unsigned or modified package {name}")
                (staged / name).write_bytes(data)
                packages.append(name)
        if args.keys:
            override = ["-tuf-timestamp-file", args.timestamp_file.resolve(strict=True)] if args.timestamp_file else []
            subprocess.run([args.tool.resolve(strict=True), *override, "-semver", version,
                            "-tuf-version", str(args.generation), "-tuf-dir", str(tmp / "roles"),
                            "-tuf-keys-dir", args.keys.resolve(strict=True),
                            "-tuf-out-anchor", str(tmp / "anchor"), "-artifact", ",".join(packages),
                            "-bundle", str(tmp / "initial.zip")], cwd=staged, check=True, stdout=subprocess.DEVNULL)
            if (tmp / "anchor").read_bytes() != anchor:
                parser.error("local signing root differs from trusted release root")
        else:
            # Import the exact signed documents. Re-signing at the same
            # generation would equivocate about their issue and expiry dates.
            archive = dist / f"ARA-VPN-{version}.zip"
            if archive.stat().st_size > 160 << 20 or hashlib.sha256(archive.read_bytes()).hexdigest() != digests.get(archive.name):
                parser.error("unsigned or oversized release archive")
            (tmp / "roles").mkdir()
            with zipfile.ZipFile(archive) as z:
                for role in ("root.json", "snapshot.json", "targets.json"):
                    if z.namelist().count(role) != 1 or z.getinfo(role).file_size > 1 << 20:
                        parser.error("missing, duplicate or oversized role")
                    data = z.read(role)
                    if json.loads(data)["signed"]["version"] != args.generation:
                        parser.error("unexpected generation in " + role)
                    (tmp / "roles" / role).write_bytes(data)
        # No seeds, archives, or online timestamps are part of the approval.
        for role in ("root.json", "snapshot.json", "targets.json"):
            shutil.copyfile(tmp / "roles" / role, staged / role)
        for file in staged.iterdir():
            file.chmod(0o644)
        staged.chmod(0o755)
        staged.rename(dest)
    print(f"Prepared {version}, generation {args.generation}, 12 signed packages")


if __name__ == "__main__":
    main()
