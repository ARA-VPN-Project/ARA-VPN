#!/usr/bin/env python3
"""Loopback-only sharing regression, Python stdlib + openssl.
Usage: python3 share_wire.py CONTROL EDGE ARA SINGBOX [QR_DECODER]
The optional decoder receives a private directory of *.png and matching *.txt
URL fixtures. It must compare locally and return nonzero on any mismatch.
"""
import base64
import contextlib
import http.client
import json
import os
from pathlib import Path
import selectors
import socket
import socketserver
import ssl
import struct
import subprocess as sp
import sys
import tempfile
import time
import traceback
import urllib.parse as url
import zlib

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "transport"))
import ingress_next as lab

IP = "127.0.0.1"
MODES = {
    "": (3, 1, 1, 1), "mixed": (3, 1, 1, 1), "vless": (3, 0, 0, 0),
    "trojan": (0, 1, 0, 0), "hysteria2": (0, 0, 1, 0), "anytls": (0, 0, 0, 1),
    "vless-trojan": (3, 1, 0, 0), "vless-hysteria2": (3, 0, 1, 0),
    "vless-anytls": (3, 0, 0, 1), "trojan-hysteria2": (0, 1, 1, 0),
}
step = "startup"


class Failure(Exception):
    """Only fixed, non-sensitive diagnostic strings are allowed."""


def check(value, reason):
    if not value:
        raise Failure(reason)


def gateway_base():
    # Three TLS listeners each need two additional TCP ports.
    for _ in range(50):
        base = lab.port(True)
        extra = set(range(base + 2, base + 6))
        if not extra.isdisjoint(lab.RESERVED):
            continue
        try:
            for port in extra:
                with socket.socket() as test:
                    test.bind((IP, port))
        except OSError:
            continue
        lab.RESERVED.update(extra)
        return base
    raise Failure("no gateway ports")


def check_png(data):
    check(data[:8] == b"\x89PNG\r\n\x1a\n", "PNG signature")
    pos, pixels = 8, bytearray()
    while pos < len(data):
        size, kind = struct.unpack_from(">I4s", data, pos)
        end = pos + 8 + size
        crc, = struct.unpack_from(">I", data, end)
        check(crc == zlib.crc32(data[pos + 4:end]), "PNG checksum")
        if pos == 8:
            check(kind == b"IHDR" and size == 13, "PNG header")
            width, height = struct.unpack_from(">II", data, pos + 8)
            check(128 <= width == height <= 4096, "QR dimensions")
        if kind == b"IDAT":
            pixels.extend(data[pos + 8:end])
        if kind == b"IEND":
            check(end + 4 == len(data) and not size and zlib.decompress(pixels), "PNG end")
            return
        pos = end + 4
    raise Failure("incomplete PNG")


def outbound(uri):
    q = dict(url.parse_qsl(uri.query))
    check(uri.hostname == IP and uri.username and q.get("sni") == lab.NAME
          and "insecure" not in q and "allowInsecure" not in q, "unsafe endpoint")
    tls = dict(enabled=True, server_name=q["sni"])
    out = dict(type=uri.scheme, server=IP, server_port=uri.port, tls=tls)
    mode = uri.scheme
    if mode == "vless":
        out.update(uuid=uri.username, packet_encoding="xudp")
        mode = q["type"]
        if q["security"] == "reality":
            mode = "reality"
            tls.update(utls=dict(enabled=True, fingerprint=q["fp"]),
                       reality=dict(enabled=True, public_key=q["pbk"], short_id=q["sid"]))
        elif mode == "ws":
            out["transport"] = dict(type="ws", path=q["path"], headers={"Host": q["host"]})
            tls.update(alpn=[q["alpn"]])
        else:
            check(mode == "tcp" and q["security"] == "tls", "VLESS transport")
    else:
        check(mode in ("anytls", "hysteria2", "trojan"), "unknown scheme")
        out["password"] = uri.username
    return "uri-" + mode, out


def client_tls(out, ca):
    check(out["tls"]["enabled"] and not out["tls"].get("insecure"), "unverified TLS")
    if not out["tls"].get("reality"):
        out["tls"]["certificate_path"] = ca


def wire(root, sing, ca, dest, links, native, count=27):
    global step
    clients = [outbound(u) for u in links]
    for row in native:
        out = row["client_config"]["outbounds"][0]
        check(out["server"] == IP and out["type"] == "vless" and
              row["transport"] in ("tcp", "ws", "reality"), "native endpoint")
        clients.append(("ara-" + row["transport"], out))
    check(len(clients) == len({(o["server_port"], m) for m, o in clients}) == count, "client count")
    failed = 0
    for i, (mode, out) in enumerate(clients):
        step, name = mode, "client" + str(i)
        client_tls(out, ca)
        listen = lab.port()
        inbound = dict(type="direct", listen=IP, listen_port=listen, override_address=IP, override_port=dest)
        config = lab.save(root / (name + ".json"), dict(inbounds=[inbound], outbounds=[out]))
        with contextlib.ExitStack() as group:
            try:
                lab.start(group, root, name, [sing, "run", "-c", config], listen)
                for proto in ("tcp", "udp"):
                    step = mode + " " + proto
                    lab.echo(listen, proto)
            except (RuntimeError, OSError) as exc:
                failed += 1
                print("FAIL", i, step, type(exc).__name__, lab.reason(root, name), flush=True)
            else:
                print("PASS", i, mode, "TCP UDP", flush=True)
    print("Wire success", len(clients) - failed, "of", len(clients))
    return failed


def denied_wire(root, sing, ca, dest, old, control):
    """Fresh client sessions only. Each withdrawn URI has its own TCP/UDP
    listener. A permitted URI uses the same process, routing and echo server
    before and after the probes, so a failed client cannot count as denial."""
    global step
    step = "withdrawn URI probes"
    inbounds, outbounds, rules = [], [], []
    listeners = []
    for i, uri in enumerate([control, *old]):
        mode, out = outbound(uri)
        client_tls(out, ca)
        port = lab.port()
        listeners.append((port, mode))
        tag = "in-" + str(i)
        out["tag"] = "out-" + str(i)
        inbounds.append(dict(type="direct", tag=tag, listen=IP, listen_port=port,
                             override_address=IP, override_port=dest))
        outbounds.append(out)
        rules.append(dict(inbound=[tag], action="route", outbound=out["tag"]))
    config = lab.save(root / "withdrawn.json",
                      dict(inbounds=inbounds, outbounds=outbounds, route=dict(rules=rules)))
    with contextlib.ExitStack() as group:
        live = listeners[0][0]
        lab.start(group, root, "withdrawn", [sing, "run", "-c", config], live)
        for proto in ("tcp", "udp"):
            lab.echo(live, proto)
        pending = group.enter_context(selectors.DefaultSelector())
        for port, mode in listeners[1:]:
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                client = group.enter_context(socket.socket(type=kind))
                client.settimeout(2)
                client.connect((IP, port))
                client.sendall(os.urandom(91))
                pending.register(client, selectors.EVENT_READ, (mode, kind))
        # A TCP timeout is not evidence of rejection. Require EOF or reset.
        # UDP has no EOF: watch all datagrams concurrently for one echo deadline.
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            for key, _ in pending.select(max(0, deadline - time.monotonic())):
                mode, kind = key.data
                step = "withdrawn " + mode + (" TCP" if kind == socket.SOCK_STREAM else " UDP")
                try:
                    check(key.fileobj.recv(65535) == b"" and kind == socket.SOCK_STREAM,
                          "withdrawn URI returned data")
                except ConnectionResetError:
                    check(kind == socket.SOCK_STREAM, "UDP listener reset")
                pending.unregister(key.fileobj)
        for key in pending.get_map().values():
            check(key.data[1] == socket.SOCK_DGRAM, "withdrawn TCP connection did not close")
        for proto in ("tcp", "udp"):
            lab.echo(live, proto)
    print("PASS", len(old), "withdrawn URI clients closed TCP and returned no UDP payload", flush=True)


def gateway_refresh(root):
    # Local grants refresh every two seconds. Wait for the next gateway
    # snapshot after that window, even if a process restart was unnecessary.
    path = root / "client-transports-status.json"
    earliest = time.time() + 2.1

    def ready():
        return (path.exists() and path.stat().st_mtime >= earliest
                and lab.load(path).get("state") == "running")

    lab.wait_for(ready, 10, "gateway grant refresh")


def run(root, stack, control, edge, ara, sing, decoder=None):
    global step
    check(IP == lab.IP, "loopback required")
    step = "TLS"
    ca, key = str(root / "server.pem"), str(root / "server.key")
    sp.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-sha256",
            "-days", "1", "-subj", "/CN=edge.example", "-addext",
            "subjectAltName=DNS:edge.example,IP:127.0.0.1", "-addext",
            "basicConstraints=critical,CA:TRUE", "-keyout", key, "-out", ca],
           check=True, capture_output=True, timeout=15)
    tls = ssl.create_default_context(cafile=ca)
    panel, ep, ru, ad, can, dest = [lab.port() for _ in range(6)]
    origin = f"https://{IP}:{panel}"
    env = dict(ARA_PUBLIC_URL=origin, ARA_LOCAL_SUB_EDGE="edge", ARA_LOCAL_SUB_RU_PORT=str(ru),
               ARA_SUB_CA="system", ARA_REQUIRE_SERVING_ROUTES="0", ARA_STATE_DIR=str(root))
    step = "panel"
    lab.start(stack, root, "control", [control, "-state-dir", str(root), "-panel-id", "owner",
              "-listen", f"{IP}:{panel}", "-tls-cert", ca, "-tls-key", key], panel, **env)
    token = (root / "control.token").read_text().strip()

    def call(path, payload=None, expect=(200, 201), ua="ara-local-test", raw=False):
        headers = {"User-Agent": ua}
        admin = not path.startswith("https:")
        if admin:
            check(path.startswith(("nodes", "links", "subscriptions", "client-transports")), "API path")
            path = "/api/v1/" + path
            headers.update({"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        else:
            check(path.startswith(origin + "/"), "invalid test origin")
            path = path[len(origin):]
        conn = http.client.HTTPSConnection(IP, panel, context=tls, timeout=8)
        try:
            body = json.dumps(payload) if payload is not None else None
            conn.request("POST" if body else "GET", path, body, headers)
            res = conn.getresponse()
            data = res.read()
            if res.status not in expect:
                codes = ("VALIDATION_FAILED", "UNSUPPORTED_CAPABILITY", "AUTH_FAILED",
                         "CONFLICT", "INTERNAL", "UNAVAILABLE", "REALITY")
                reason = next((x for x in codes if x.encode() in data), "other")
                raise Failure(f"HTTP {res.status} {reason}")
            if res.status >= 400:
                return
            if not admin or path.endswith(("/qr", "/device-access")):
                check(res.getheader("Cache-Control") == "no-store", "cacheable secret")
            return data if raw else json.loads(data)
        finally:
            conn.close()

    def cli(*args):
        p = sp.run([ara, "--state-dir", str(root), "--json", "subscription", *args],
                   env={**os.environ, **env, "ARA_PANEL_ID": "owner"}, cwd=root,
                   capture_output=True, timeout=10)
        check(p.returncode == 0, "CLI status")
        return json.loads(p.stdout)["data"]

    def parse(link, ua="ara-local-test"):
        raw = base64.b64decode(call(link, ua=ua, raw=True), validate=True)
        return [url.urlsplit(x) for x in raw.decode().splitlines()]

    def formats(link):
        data = call("subscriptions/qr", dict(url=link, formats_only=True))
        check(set(data) == {"formats"}, "format preview exposed data")
        keys = {"mobile", "mixed", "ara", "vless", "trojan", "hysteria2", "anytls"}
        return {k: v for k, v in data["formats"].items() if k in keys}

    images = root / "qr"
    images.mkdir()

    def qr(name, full):
        data = call("subscriptions/qr", dict(url=full))
        png = base64.b64decode(data["png"], validate=True)
        check_png(png)
        (images / (name + ".png")).write_bytes(png)
        (images / (name + ".txt")).write_text(full)

    def rejected_qr(link):
        call("subscriptions/qr", dict(url=link), expect=(409,))

    step = "legacy issuance"
    for node, country, role in [("edge", "RU", "ru"), ("exitnl", "NL", "foreign")]:
        call("nodes", dict(id=node, country=country, role=role, priority=1))
    call("nodes/ingress", dict(id="edge", address=f"{IP}:{ep}", sni=lab.NAME))
    call("links", dict(edge_id="edge", exit_id="exitnl", priority=1, transport="tcp"))
    profiles = [dict(kind="policy", node_id="edge"),
                dict(kind="transit", node_id="exitnl", edge_node_id="edge"),
                dict(kind="direct", node_id="edge")]
    res = call("subscriptions", dict(account_id="testacct", name="Проверка", profiles=profiles))
    subid, link = res["subscription"]["id"], res["url"]
    initial = call(link)["profiles"]
    legacy = parse(link + "?format=links")
    check(len(initial) == len(legacy) == 3 and all(i.scheme == "vless" for i in legacy), "legacy")
    pin = next(i.port for i in legacy if i.port not in (ep, ru))
    check(pin not in lab.RESERVED and {i.port for i in legacy} == {ep, pin, ru}, "route ports")
    lab.RESERVED.add(pin)
    check(formats(link) == dict(ara=3, mobile=3, mixed=3, vless=3), "legacy formats")
    rejected_qr(link + "?format=links&protocol=anytls")
    print("PASS HTTPS, legacy links and native ARA on three distinct ports", flush=True)

    step = "edge"
    lab.fixture(stack, socketserver.ThreadingTCPServer, lab.Canary, can)
    lab.fixture(stack, socketserver.ThreadingTCPServer, lab.EchoTCP, dest)
    lab.fixture(stack, socketserver.ThreadingUDPServer, lab.EchoUDP, dest)
    adapter = dict(inbounds=[dict(type="socks", listen=IP, listen_port=ad)], outbounds=[dict(type="direct")])
    lab.start(stack, root, "adapter", [sing, "run", "-c", lab.save(root / "adapter.json", adapter)], ad)
    status = root / "edge-status.json"
    cfg = dict(access_listen=f"{IP}:{ep}", tls_cert=ca, tls_key=key, ca_cert=ca, state_dir=str(root / "state"),
               status_file=str(status), current_foreign_id="exitnl", quota_bytes=500000000, probe_interval_s=1,
               stability_window_s=1, probe_timeout_ms=3000, lan_exceptions=[IP + "/32"],
               local_panel=dict(database=str(root / "control.db"), edge_id="edge", owner="owner"),
               routes=[dict(listen=f"{IP}:{pin}", exit_id="exitnl"), dict(listen=f"{IP}:{ru}", exit_id="localru")],
               exits=[dict(id=k, country=c, role=r, priority=1, socks_addr=f"{IP}:{ad}", probe_addr=f"{IP}:{can}")
                      for k, c, r in [("exitnl", "NL", "foreign"), ("localru", "RU", "ru")]])
    lab.start(stack, root, "edge", [edge, "-config", lab.save(root / "edge.json", cfg)], ep,
              ARA_GATEWAY_DIR=str(root), ARA_GATEWAY_BIN=sing, ARA_GATEWAY_SNI=lab.NAME,
              ARA_GATEWAY_CA=ca, ARA_TRANSIT_DIR="")
    step = "gateway"
    lab.wait_for(lambda: call("client-transports")["state"] == "idle", 8, "gateway initially idle")
    settings = dict(base=gateway_base(), reality=True, hysteria2=True, anytls=True, trojan=True)
    plan = call("client-transports", dict(settings=settings))
    call("client-transports", plan, expect=(202,))
    lab.wait_for(lambda: call("client-transports")["state"] == "running", 15, "gateway")
    lab.wait_for(lambda: sum(n["state"] == "healthy" for n in lab.load(status).get("nodes", [])) == 2,
                 12, "health")

    def change(transport, protocols):
        rows = [dict(p, transport=transport, protocols=protocols) for p in profiles]
        call("subscriptions/profiles", dict(id=subid, profiles=rows))

    step = "legacy plus REALITY"
    change("tcp-reality", "vless")
    dual = parse(link + "?format=links")
    check(len(dual) == 6 and dual[:3] == legacy and call(link)["profiles"][:3] == initial, "legacy order")
    check(all(url.parse_qs(i.query).get("security") == ["reality"] for i in dual[3:]), "missing REALITY")
    print("PASS TCP names, positions and credentials retained with REALITY")
    step = "mixed"
    change("all", "mixed")
    expected = {mode or "mobile": 3 * sum(values) for mode, values in MODES.items() if "-" not in mode}
    expected["ara"] = 9
    check(formats(link) == expected, "formats_only counts")
    qr("native", link)
    for mode, counts in MODES.items():
        step = "format " + (mode or "default")
        current = link + "?format=links" + ("&protocol=" + mode if mode else "")
        result = parse(current)
        qr(mode or "default", current)
        schemes = ("vless", "trojan", "hysteria2", "anytls")
        check(tuple(sum(x.scheme == m for x in result) for m in schemes) == tuple(3 * i for i in counts),
              "scheme count")
        if not mode:
            links = result
        else:
            check({i._replace(fragment="") for i in result} <= {i._replace(fragment="") for i in links},
                  "override credentials")
    native = call(link)["profiles"]
    check(len(native) == 9 and native[:3] == initial and links[:3] == legacy, "mixed legacy continuity")
    for user in ["Shadowrocket", "Hiddify", "Happ", "Incy"]:
        check(parse(link, user) == links, "format selection")
    print("PASS 10 export modes, four automatic selectors, formats_only and original TCP labels")
    failures = wire(root, sing, ca, dest, links, native)

    # Strict per-route choices constrain both the catalog and actual admission.
    # Compare endpoint and authentication material, ignoring display labels.
    def credentials(items):
        return {u._replace(fragment="") for u in items}

    def same_clients(items, wanted):
        check(len(items) == len(wanted) and credentials(items) == credentials(wanted),
              "unexpected selected protocol, route or credential")

    step = "only Hysteria2 and AnyTLS"
    gateway = call("client-transports")
    change("tcp", "only:hysteria2,anytls")
    gateway_refresh(root)
    check(formats(link) == dict(mobile=6, mixed=6, hysteria2=3, anytls=3), "limited format preview")
    selected = [u for u in links if u.scheme in ("hysteria2", "anytls")]
    withdrawn = [u for u in links if u.scheme in ("vless", "trojan")]
    check(len(selected) == 6 and len(withdrawn) == 12, "initial protocol partition")
    public = link + "?format=links"
    for mode in ("", "mixed", "hysteria2", "anytls"):
        address = public + ("&protocol=" + mode if mode else "")
        result = parse(address)
        same_clients(result, selected if mode in ("", "mixed") else [u for u in selected if u.scheme == mode])
        qr("limited-" + (mode or "default"), address)
        if not mode:
            limited = result
    for address in (link, public + "&protocol=vless", public + "&protocol=trojan"):
        call(address, expect=(409,))
        rejected_qr(address)
    print("PASS strict Hysteria2 and AnyTLS exports, QR and unsupported native/VLESS/Trojan denial")
    failures += wire(root, sing, ca, dest, limited, [], count=6)
    denied_wire(root, sing, ca, dest, withdrawn, limited[0])

    step = "different protocol choices on each route"
    choices = [(ep, "reality,trojan"), (pin, "ws,hysteria2"), (ru, "tcp,anytls")]
    rows = [dict(p, transport="tcp", protocols="only:" + modes)
            for p, (_, modes) in zip(profiles, choices)]
    call("subscriptions/profiles", dict(id=subid, profiles=rows))
    gateway_refresh(root)
    wanted = set()
    for port, modes in choices:
        for mode in modes.split(","):
            target = gateway[mode + "_ports"][str(port)] if mode in ("reality", "anytls") else port
            wanted.add(("uri-" + mode, target))
    routed = parse(public)
    check(len(routed) == 6 and {(outbound(u)[0], u.port) for u in routed} == wanted, "cross-route export")
    same_clients(routed, [u for u in links if (outbound(u)[0], u.port) in wanted])
    same_clients(parse(public + "&protocol=mixed"), routed)
    for mode in ("vless", "trojan", "hysteria2", "anytls"):
        same_clients(parse(public + "&protocol=" + mode), [u for u in routed if u.scheme == mode])
    check(formats(link) == dict(mobile=6, mixed=6, ara=3, vless=3, trojan=1, hysteria2=1, anytls=1),
          "route-specific format preview")
    native_choices = call(link)["profiles"]
    check(len(native_choices) == 3 and
          {("uri-" + r["transport"], r["client_config"]["outbounds"][0]["server_port"])
           for r in native_choices} == {item for item in wanted if item[0] in ("uri-tcp", "uri-ws", "uri-reality")},
          "native route-specific choices")
    failures += wire(root, sing, ca, dest, routed, [], count=6)
    denied_wire(root, sing, ca, dest, [u for u in links if (outbound(u)[0], u.port) not in wanted], routed[0])
    print("PASS separate protocol choices on policy, pinned and direct routes")

    step = "restore TCP"
    change("tcp", "vless")
    gateway_refresh(root)
    restored = parse(public)
    check(restored == legacy and call(link)["profiles"] == initial, "original TCP profiles not restored")
    failures += wire(root, sing, ca, dest, restored, [], count=3)
    step = "restore mixed"
    change("all", "mixed")
    gateway_refresh(root)
    check(parse(public) == links and formats(link) == expected, "mixed export not restored")
    print("PASS restored TCP on all routes and returned to original mixed subscription")

    step = "additional device"

    def device(action, device_id=""):
        return call("subscriptions/device-access", dict(id=subid, device_id=device_id,
                    name="second" if not device_id else "", action=action))

    check(call("subscriptions/link?id=" + subid)["url"] == link, "main URL")
    second, third = device("add"), device("add")
    sid = second["device_id"]
    secondary = second["url"]
    other = third["url"]
    newlist = parse(secondary + "?format=links")
    check(len(newlist) == 18 and {i.username for i in newlist}.isdisjoint(i.username for i in links),
          "device credential isolation")
    check(formats(secondary) == expected, "device formats")
    qr("secondary", secondary)
    check(device("link", sid)["url"] == secondary, "view rotated URL")
    flags = ["device-link", "--id", subid, "--device", sid]
    check(cli(*flags)["url"] == secondary, "CLI preview")
    renewed = device("rotate-link", sid)["url"]
    check(renewed != secondary and parse(renewed + "?format=links") == newlist, "rotation credentials")
    call(secondary, expect=(401,))
    call(secondary + "?format=links", expect=(401,))
    rejected_qr(secondary)
    call("subscriptions/qr", dict(url=secondary, formats_only=True), expect=(409,))
    check(cli(*flags)["url"] == renewed, "CLI saved link")
    latest = cli(*flags, "--rotate")["url"]
    check(device("link", sid)["url"] == latest and parse(latest + "?format=links") == newlist, "CLI reissue")
    call(renewed, expect=(401,))
    qr("reissued", latest)
    device("revoke", sid)
    call(latest, expect=(401,))
    rejected_qr(latest)
    check(parse(link + "?format=links") == links and device("link", third["device_id"])["url"] == other,
          "unrelated URL changed")
    call(other)
    print("PASS device preview, API and CLI rotations, revocation and isolation")
    step = "main rotation"
    new = call("subscriptions/rotate", dict(id=subid, grace_seconds=0))["url"]
    check(new != link, "primary rotation")
    call(link, expect=(401,))
    call(link + "?format=links", expect=(401,))
    rejected_qr(link)
    call(other)
    check(parse(new + "?format=links") == links, "main rotation changed identities")
    step = "negative"
    call(new + "?format=links&protocol=unknown", expect=(400,))
    call(new + "?format=links&protocol=trojan&protocol=vless", expect=(400,))
    change("reality", "vless")
    check(formats(new) == dict(ara=3, mobile=3, mixed=3, vless=3), "REALITY-only formats")
    for mode in ("trojan", "anytls", "hysteria2", "trojan-hysteria2", "vless-trojan",
                 "vless-hysteria2", "vless-anytls"):
        current = new + "?format=links&protocol=" + mode
        rejected_qr(current)
        if "vless" not in mode:
            call(current, expect=(409,))
    print("PASS invalid format denial and unavailable QR HTTP 409")
    step = "revoke"
    call("subscriptions/revoke", dict(id=subid))
    for target in (new, new + "?format=links", other):
        call(target, expect=(401,))
        rejected_qr(target)
    print("PASS primary rotation, subscription revocation")
    step = "CLI direct"
    for cmd, account in [("create", "testacct"), ("provision", "extra")]:
        issued = cli(cmd, "--account", account, "--name", "Direct", "--profile", "direct:edge")
        direct = issued["url"] + "?format=links"
        check(parse(direct)[0].port == ru, "CLI dedicated port")
        cli("set-profiles", "--id", issued["subscription"]["id"], "--profile", "direct:edge")
        check(parse(direct)[0].port == ru, "CLI edit port")
    print("PASS CLI dedicated port on create, provision and set-profiles")
    step = "QR decode"
    total = len(list(images.glob("*.png")))
    check(total == 17, "QR count")
    if decoder:
        result = sp.run([decoder, str(images)], cwd=images, capture_output=True, timeout=30)
        check(result.returncode == 0, "offline QR comparison")
        print("PASS", total, "PNG images and independent QR URL comparisons")
    else:
        print("PASS", total, "PNG images. QR decoding not performed (no decoder supplied).")
    return int(bool(failures))


if __name__ == "__main__":
    if len(sys.argv) not in (5, 6):
        sys.exit(__doc__)
    os.umask(0o077)
    for k in list(os.environ):
        if k.startswith("ARA_") or k.lower().endswith("_proxy"):
            del os.environ[k]
    with tempfile.TemporaryDirectory(prefix="ara-share-") as directory, contextlib.ExitStack() as stack:
        root = Path(directory).resolve()
        try:
            binaries = [str(Path(p).resolve(strict=True)) for p in sys.argv[1:]]
            status = run(root, stack, *binaries)
        except Exception as exc:
            # URLs, imported credentials, logs and process arguments remain private.
            print("FAIL", step, type(exc).__name__, str(exc) if isinstance(exc, Failure) else "",
                  traceback.extract_tb(exc.__traceback__)[-1].lineno, lab.reason(root, "edge"),
                  lab.reason(root, "control"))
            status = 1
        sys.exit(status)
