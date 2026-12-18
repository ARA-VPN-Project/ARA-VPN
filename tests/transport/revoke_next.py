#!/usr/bin/env python3
"""Debian loopback regression: withdraw only one of two live LocalPanel routes.

Run beside ingress_next.py with ARA_EDGE_BIN and ARA_TEST_SING_BOX_PATH.
A Python VLESS/TLS client keeps the original sockets: no automatic reconnect.
"""
import contextlib
import os
from pathlib import Path
import socket
import socketserver
import sqlite3
import ssl
import struct
import subprocess as sp
import tempfile
import time
import uuid

import ingress_next as lab

IP = lab.IP
MAX_CUT = 3.2  # 2 s full refresh plus scheduling allowance, below echo idle timeout


def create_panel(db, device, main, pinned):
    # The fixture has only the local reader's inputs. The real controlstore
    # creates its own profile grants, budget and activity tables on first use.
    db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE accounts(id TEXT PRIMARY KEY, created_at TEXT, notes TEXT);
        CREATE TABLE nodes(id TEXT PRIMARY KEY, ingress_addr TEXT, revoked_at TEXT, role TEXT);
        CREATE TABLE devices(id TEXT PRIMARY KEY, account_id TEXT, created_at TEXT,
                             revoked_at TEXT, vless_uuid TEXT, expires_unix INTEGER);
        CREATE TABLE subscriptions(id TEXT PRIMARY KEY, account_id TEXT, owner_panel TEXT,
            name TEXT, limits_bytes INTEGER, expires_at TEXT, revoked_at TEXT,
            active INTEGER, transferred_to TEXT, primary_device_id TEXT);
        CREATE TABLE subscription_profiles(subscription_id TEXT, seq INTEGER, kind TEXT,
            node_id TEXT, ingress_addr TEXT, route_port INTEGER, limit_bytes INTEGER,
            download_bps INTEGER, upload_bps INTEGER, PRIMARY KEY(subscription_id,seq));
        CREATE TABLE sub_rate(subscription_id TEXT PRIMARY KEY, download_bps INTEGER, upload_bps INTEGER);
        CREATE TABLE sub_quota_device(subscription_id TEXT, device_id TEXT, limit_bytes INTEGER);
        CREATE TABLE subscription_device_links(subscription_id TEXT, device_id TEXT);
        INSERT INTO accounts VALUES('acct',CURRENT_TIMESTAMP,'');
        INSERT INTO subscriptions VALUES('sub','acct','owner','fixture',500000000,
                                          NULL,NULL,1,NULL,'dev');
    """)
    address = f"{IP}:{main}"
    db.execute("INSERT INTO nodes VALUES('edge',?,NULL,'ru')", (address,))
    db.execute("INSERT INTO devices VALUES('dev','acct',CURRENT_TIMESTAMP,NULL,?,0)", (str(device),))
    add_route(db, address, 0)
    add_route(db, address, pinned)
    db.commit()


def add_route(db, address, port):
    db.execute("""INSERT INTO subscription_profiles
                  (subscription_id,seq,kind,node_id,ingress_addr,route_port)
                  VALUES('sub',?,'transit',?,?,?)""",
               (1 if port else 0, "test" if port else "edge", address, port))


def exact(sock, size):
    result = bytearray()
    while len(result) < size:
        part = sock.recv(size - len(result))
        if not part:
            raise EOFError
        result.extend(part)
    return bytes(result)


def open_session(stack, tls, port, device, dest, mode):
    raw = socket.create_connection((IP, port), timeout=3)
    try:
        conn = tls.wrap_socket(raw, server_hostname=lab.NAME)
    finally:
        raw.close()
    # VLESS TCP=1, UDP=2, fixed IPv4 target. A rejection must arrive after
    # verified TLS, before the VLESS acknowledgment. Timeouts are failures.
    header = b"\0" + device.bytes + struct.pack("!BBHB", 0, mode, dest, 1) + socket.inet_aton(IP)
    with contextlib.ExitStack() as pending:
        pending.enter_context(conn)
        try:
            conn.sendall(header)
            ack = exact(conn, 2)
        except (EOFError, ConnectionResetError, ssl.SSLEOFError):
            return None
        lab.check(ack == b"\0\0", "invalid VLESS acknowledgment")
        pending.pop_all()
        stack.enter_context(conn)
        return conn, mode


def ping(pair):
    conn, mode = pair
    data = os.urandom(127)
    expected = struct.pack("!H", len(data)) + data if mode == 2 else data
    conn.sendall(expected)
    lab.check(exact(conn, len(expected)) == expected, "echo mismatch")


def revoke(db, name, route, removed, surviving, connect):
    for pair in removed + surviving:
        ping(pair)
    count = db.execute("DELETE FROM subscription_profiles WHERE subscription_id='sub' AND route_port=?",
                       (route,)).rowcount
    lab.check(count == 1, "wrong deletion count")
    db.commit()
    started = time.monotonic()
    waiting = dict(removed)
    for conn in waiting:
        conn.settimeout(0.025)
    while waiting:
        # Send nothing on the withdrawn connections. A read-side close proves
        # active revocation rather than a failure on the next quota reservation.
        for conn, mode in list(waiting.items()):
            try:
                lab.check(conn.recv(1) == b"", "unexpected data on idle session")
            except socket.timeout:
                continue
            except (ConnectionResetError, ssl.SSLEOFError):
                pass
            elapsed = time.monotonic() - started
            lab.check(elapsed < MAX_CUT, name + " close exceeded refresh budget")
            print("PASS", name, "TCP" if mode == 1 else "UDP", "closed in",
                  round(elapsed * 1000), "ms", flush=True)
            del waiting[conn]
        lab.check(time.monotonic() - started < MAX_CUT, name + " idle sessions still open")
        for pair in surviving:
            ping(pair)
    for mode in (1, 2):
        lab.check(connect(route, mode) is None, name + " accepted withdrawn identity")
    for pair in surviving:
        ping(pair)
    print("PASS", name, "rejects TCP/UDP reconnect; surviving streams still echo", flush=True)


def run(root, stack):
    edge = str(Path(os.environ["ARA_EDGE_BIN"]).resolve(strict=True))
    sing = str(Path(os.environ["ARA_TEST_SING_BOX_PATH"]).resolve(strict=True))
    ca, key = str(root / "cert.pem"), str(root / "key.pem")
    sp.run(["openssl", "req", "-x509", "-nodes", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "1",
            "-subj", "/CN=" + lab.NAME, "-addext", "subjectAltName=DNS:" + lab.NAME,
            "-keyout", key, "-out", ca], stdout=sp.DEVNULL, stderr=sp.DEVNULL, check=True, timeout=10)
    canary, dest = lab.port(), lab.port()
    lab.fixture(stack, socketserver.ThreadingTCPServer, lab.Canary, canary)
    lab.fixture(stack, socketserver.ThreadingTCPServer, lab.EchoTCP, dest)
    lab.fixture(stack, socketserver.ThreadingUDPServer, lab.EchoUDP, dest)
    # A real SOCKS relay bound to loopback. All selected targets are fixtures.
    adapter = lab.port()
    proxy = dict(inbounds=[dict(type="socks", listen=IP, listen_port=adapter)],
                 outbounds=[dict(type="direct")])
    lab.start(stack, root, "adapter", [sing, "run", "-c", lab.save(root / "adapter.json", proxy)], adapter)
    main, pinned = lab.port(), lab.port()
    device = uuid.uuid4()
    path = root / "control.db"
    db = stack.enter_context(contextlib.closing(sqlite3.connect(path, timeout=5)))
    create_panel(db, device, main, pinned)
    status = root / "edge-status.json"
    cfg = dict(access_listen=f"{IP}:{main}", tls_cert=ca, tls_key=key,
               ca_cert=ca, state_dir=str(root / "state"), status_file=str(status),
               current_foreign_id="test", quota_bytes=500000000, probe_interval_s=1,
               stability_window_s=1, probe_timeout_ms=3000, lan_exceptions=[IP + "/32"],
               local_panel=dict(database=str(path), edge_id="edge", owner="owner"),
               routes=[dict(listen=f"{IP}:{pinned}", exit_id="test")],
               exits=[dict(id="test", country="NL", role="foreign", priority=1,
                           socks_addr=f"{IP}:{adapter}", probe_addr=f"{IP}:{canary}")])
    lab.start(stack, root, "edge", [edge, "-config", lab.save(root / "edge.json", cfg)], main,
              ARA_GATEWAY_DIR="", ARA_TRANSIT_DIR="")
    lab.wait_for(lambda: any(n["state"] == "healthy" for n in
                             lab.load(status).get("nodes", [])), 15, "canary")
    tls = ssl.create_default_context(cafile=ca)

    def connect(route, mode):
        return open_session(stack, tls, route or main, device, dest, mode)

    def establish(route):
        sessions = []
        for mode in (1, 2):
            def ready():
                pair = connect(route, mode)
                if pair:
                    ping(pair)
                    sessions.append(pair)
                    return True
                return False
            lab.wait_for(ready, MAX_CUT, "route grant")
        return sessions

    policy = establish(0)
    dedicated = establish(pinned)
    print("PASS one identity, two simultaneous profiles, TCP + UDP on each", flush=True)
    revoke(db, "pinned", pinned, dedicated, policy, connect)
    add_route(db, f"{IP}:{main}", pinned)
    db.commit()
    dedicated = establish(pinned)
    print("PASS restored pinned route", flush=True)
    revoke(db, "policy", 0, policy, dedicated, connect)
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="ara-revoke-") as work, contextlib.ExitStack() as resources:
        try:
            code = run(Path(work), resources)
        except RuntimeError as err:
            print("FAIL", str(err), lab.reason(Path(work), "edge"), flush=True)
            code = 1
        except Exception as err:
            print("FAIL", type(err).__name__, lab.reason(Path(work), "edge"), flush=True)
            code = 1
    raise SystemExit(code)
