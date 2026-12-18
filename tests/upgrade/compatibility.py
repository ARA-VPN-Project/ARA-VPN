#!/usr/bin/env python3
"""Offline upgrade/reopen regression. No sockets or production state."""
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
RC=HERE.parents[1]

def run(source,phase,directory):
    overlay=directory/"overlay.json"
    target=source/"cmd/ara-control/synthetic_compatibility_test.go"
    overlay.write_text(json.dumps({"Replace":{str(target):str(HERE/"v012_test.go.in")}}))
    env={k:v for k,v in os.environ.items() if not k.startswith("ARA_")}
    env.update(GOTOOLCHAIN="local",GOWORK="off",GOPROXY="off",CGO_ENABLED="0",
               ARA_COMPAT_STEP=phase, ARA_COMPAT_DIR=str(directory),ARA_LOCAL_SUB_EDGE="edge",
               ARA_LOCAL_TROJAN="1",ARA_SUB_CA="system")
    subprocess.run(["go","test","-count=1","-mod=readonly","-overlay="+str(overlay),
                    "-run","^TestSyntheticUpgradeV012$","./cmd/ara-control"],
                   check=True,env=env,cwd=source)
    return json.loads((directory/(phase+".json")).read_text())

def snapshot(directory,previous=None):
    if not (directory/"control.db").exists():raise SystemExit("fixture db not created")
    wal=directory/"control.db-wal"
    if wal.exists() and wal.stat().st_size:
        raise SystemExit("uncheckpointed synthetic WAL before immutable read")
    con=sqlite3.connect((directory/"control.db").as_uri()+"?mode=ro&immutable=1",uri=True)
    try:
        if con.execute("PRAGMA quick_check").fetchall()!=[("ok",)] or con.execute("PRAGMA foreign_key_check").fetchall():
            raise SystemExit("Synthetic database integrity check failed")
        tables=("accounts devices nodes subscriptions subscription_profiles links route_ports "
                "sub_quota sub_leases sub_quota_device sub_rate profile_budget profile_grants "
                "subscription_device_links subscription_token_grace transport_profiles secrets "
                "subscription_activity subscription_last_activity").split()
        out={}
        for name in tables:
            cols=previous[name][0] if previous else [r[1] for r in con.execute("PRAGMA table_info("+name+")")]
            text=",".join('"'+x+'"' for x in cols)
            rows=con.execute("SELECT "+text+" FROM "+name+" ORDER BY rowid").fetchall()
            if not rows:
                raise SystemExit("missing legacy fixture rows in "+name)
            out[name]=(cols,rows)
            if previous and out[name]!=previous[name]:
                raise SystemExit("changed legacy data in "+name)
        if previous:
            rows=con.execute("SELECT DISTINCT transport,protocols FROM subscription_profiles").fetchall()
            if rows!=[("tcp","vless")]:
                raise SystemExit("unexpected default transport or protocol")
        return out
    finally:
        con.close()

def main():
    if len(sys.argv)!=2:
        raise SystemExit("usage: python3 tests/upgrade/compatibility.py /path/to/clean/stable-0.1.2")
    old=Path(sys.argv[1]).resolve()
    if old==RC or (old/"VERSION").read_text().strip()!="0.1.2":
        raise SystemExit("provide a separate ARA 0.1.2 source tree")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="ara-synthetic-") as tmp:
        directory=Path(tmp).resolve()
        expected=run(old,"seed",directory)
        baseline=snapshot(directory)
        if "transport" in baseline["subscription_profiles"][0]:
            raise SystemExit("the source is not an unmodified 0.1.2 release")
        for source,step in [(RC,"upgrade"),(RC,"upgrade"),(old,"rollback")]:
            result=run(source,step,directory)
            if expected!=result:
                raise SystemExit("catalog or subscription link changed on "+step)
            snapshot(directory,baseline)
            print(step+": legacy data identical in %d tables, links and catalogs verified"%len(baseline),flush=True)

if __name__=="__main__":
    main()
