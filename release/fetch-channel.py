#!/usr/bin/env python3
"""Stage public Debian packages for the Pages job. No signing key is needed."""
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

channel = Path(__file__).resolve().parent / "channel"
destination = Path(sys.argv[1])
destination.mkdir(mode=0o700)
latest = (channel.parents[1] / "VERSION").read_text().strip()
now = dt.datetime.now(dt.timezone.utc)
previous = 0
versions = [p for p in channel.iterdir() if p.is_dir() and re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+",p.name)]
versions.sort(key=lambda p: tuple(map(int,p.name.split("."))))
if not versions or versions[-1].name != latest:
    sys.exit("VERSION and approved releases disagree")
for base in versions:
    version = base.name
    approval = json.loads((base/"targets.json").read_bytes())["signed"]
    expiry = dt.datetime.fromisoformat(approval["expires"].replace("Z","+00:00"))
    if approval["version"] <= previous:
        sys.exit("offline generations must strictly increase")
    previous = approval["version"]
    if expiry <= now and version != latest:
        print(f"Archived {version} reached its offline expiry")
        continue
    if expiry <= now + dt.timedelta(days=30):
        print(f"::warning::Offline approval for {version} expires {expiry.isoformat()}")
    if expiry <= now:
        sys.exit("offline approval expired")
    local = destination / version
    local.mkdir()
    for role in ("root", "targets", "snapshot"):
        shutil.copyfile(base/(role+".json"), local/(role+".json"))
    for package in ("ara", "ara-control", "ara-engine", "ara-edge"):
        for arch in ("amd64","arm64","armhf"):
            name = f"{package}_{version}_{arch}.deb"
            target = approval["targets"][name]
            url = f"https://github.com/ARA-VPN-Project/ARA-VPN/releases/download/v{version}/{name}"
            subprocess.run(["curl","-q","-fsSL","--proto","=https","--proto-redir","=https",
                            "--retry","3","--max-time","120","--max-filesize","50331648",
                            "-o",local/name,url],check=True)
            data = (local/name).read_bytes()
            if len(data) != target["length"] or hashlib.sha256(data).hexdigest() != target["hashes"]["sha256"]:
                sys.exit(f"incorrect GitHub artifact {name}")
    print(f"Staged {version}, 12 packages")
