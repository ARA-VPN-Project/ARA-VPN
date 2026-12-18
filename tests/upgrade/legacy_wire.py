#!/usr/bin/env python3
"""Real 0.1.2 -> 0.1.6 upgrade on 127.0.0.1, with disposable state only.

python3 -B tests/upgrade/legacy_wire.py OLD_CONTROL OLD_EDGE NEW_CONTROL NEW_EDGE SING_BOX

Supply the two release pairs and sing-box 1.14.9. No downloads, privileged
operations, system trust changes or persistent logs. Never print HTTP bodies,
URIs, client configs, command lines or exceptions containing test credentials.
"""
import base64
import contextlib
import copy
import http.client
import json
import os
from pathlib import Path
import socket
import socketserver
import sqlite3
import ssl
import subprocess as sp
import sys
import tempfile
import threading
from urllib.parse import parse_qsl, unquote, urlsplit

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "transport"))
import ingress_next as lab

IP = "127.0.0.1"
check = lab.check
stage = "setup"


def note(label):
    global stage
    stage = label
    print("TEST", label, flush=True)


def launch(stack, root, command, port, **variables):
    # A host's panel, gateway and proxy settings must never affect this lab.
    env = {k: os.environ[k] for k in ("PATH", "LANG", "LC_ALL") if k in os.environ}
    env.update(HOME=str(root), TMPDIR=str(root), **variables)
    proc = sp.Popen(command, cwd=root, env=env, stdin=sp.DEVNULL,
                    stdout=sp.DEVNULL, stderr=sp.DEVNULL, start_new_session=True)
    stack.callback(lab.stop, proc)

    def listening():
        check(proc.poll() is None, "binary stopped before readiness")
        with socket.socket() as sock:
            sock.settimeout(0.25)
            return sock.connect_ex((IP, port)) == 0
    lab.wait_for(listening, 10, "process readiness")


def gateway_base():
    for _ in range(50):
        base = lab.port()
        others = (base + 2, base + 4)
        if lab.RESERVED.intersection(others):
            continue
        try:
            for n in others:
                with socket.socket() as sock:
                    sock.bind((IP, n))
        except OSError:
            continue
        lab.RESERVED.update(others)
        return base
    raise RuntimeError("no loopback gateway ports")


class Panel:
    def __init__(self, root):
        self.root = root
        self.port = lab.port()
        self.origin = f"https://{IP}:{self.port}"
        self.access, self.direct = lab.port(), lab.port()
        self.ca, self.key = str(root / "cert.pem"), str(root / "key.pem")
        sp.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-sha256",
                "-days", "1", "-subj", "/CN=" + lab.NAME,
                "-addext", f"subjectAltName=DNS:{lab.NAME},IP:{IP}",
                "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", self.key, "-out", self.ca],
               check=True, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=15)
        self.tls = ssl.create_default_context(cafile=self.ca)

    def start(self, stack, binary):
        launch(stack, self.root,
               [binary, "-state-dir", str(self.root), "-panel-id", "owner",
                "-listen", f"{IP}:{self.port}", "-tls-cert", self.ca, "-tls-key", self.key],
               self.port, ARA_PUBLIC_URL=self.origin, ARA_LOCAL_SUB_EDGE="edge",
               ARA_LOCAL_SUB_RU_PORT=str(self.direct), ARA_SUB_CA="system",
               ARA_REQUIRE_SERVING_ROUTES="0", ARA_STATE_DIR=str(self.root))
        self.token = (self.root / "control.token").read_text().strip()

    def call(self, path, body=None, raw=False, codes=(200, 201)):
        headers = {"User-Agent": "ara-legacy-wire"}
        if path.startswith("https:"):
            check(path.startswith(self.origin + "/") and body is None, "foreign test URL")
            endpoint = path[len(self.origin):]
            public = True
        else:
            check("://" not in path, "invalid local API path")
            endpoint = "/api/v1/" + path
            public = False
            headers.update({"Authorization": "Bearer " + self.token, "Content-Type": "application/json"})
        conn = http.client.HTTPSConnection(IP, self.port, context=self.tls, timeout=8)
        try:
            content = json.dumps(body) if body is not None else None
            conn.request("POST" if content is not None else "GET", endpoint, content, headers)
            res = conn.getresponse()
            data = res.read()
            check(res.status in codes, "unexpected HTTP " + str(res.status))
            if public:
                check(res.getheader("Cache-Control") == "no-store", "public response cache")
            return data if raw else json.loads(data)
        finally:
            conn.close()

    def links(self, link):
        raw = self.call(link + "?format=links", raw=True)
        return base64.b64decode(raw, validate=True).decode().splitlines()

    def set_gateway(self, base, enable):
        request = dict(settings=dict(base=base, reality=enable))
        plan = self.call("client-transports", request)
        check(plan["plan_hash"] and plan["settings"]["reality"] is enable, "gateway plan")
        self.call("client-transports", plan, codes=(202,))
        target = "running" if enable else "idle"
        lab.wait_for(lambda: self.call("client-transports")["state"] == target, 15, "gateway")
        ports = self.call("client-transports").get("reality_ports", {})
        check(len(ports) == (3 if enable else 0), "unexpected gateway mapping")
        return ports


def seed(panel):
    for node, country, role in (("edge", "RU", "ru"), ("exitnl", "NL", "foreign")):
        panel.call("nodes", dict(id=node, country=country, role=role, priority=1))
    panel.call("nodes/ingress", dict(id="edge", address=f"{IP}:{panel.access}", sni=lab.NAME))
    panel.call("links", dict(edge_id="edge", exit_id="exitnl", priority=1, transport="tcp"))
    routes = [dict(kind="policy", node_id="edge", name="01 Мои правила"),
              dict(kind="transit", node_id="exitnl", edge_node_id="edge", name="02 NL + RU"),
              dict(kind="direct", node_id="edge", name="03 Прямой #1")]
    catalogs = []
    for index in (1, 2):
        name = "Пользователь " + str(index)
        sub = panel.call("subscriptions", dict(account_id=f"account{index}", name=name,
                                              profiles=routes, max_devices=3))
        sid = sub["subscription"]["id"]
        # The 0.1.2 creation endpoint does not accept custom route names.
        panel.call("subscriptions/profiles", dict(id=sid, profiles=routes))
        urls = [sub["url"]]
        if index == 1:
            urls.append(panel.call("subscriptions/device-access",
                                   dict(id=sid, action="add", name="Планшет"))["url"])
        for i, link in enumerate(urls):
            uris = panel.links(link)
            native = panel.call(link)
            check(native["name"] == name and len(native["profiles"]) == 3, "legacy catalog")
            check([unquote(urlsplit(u).fragment) for u in uris] == [r["name"] for r in routes],
                  "legacy route labels")
            check(len({urlsplit(u).username for u in uris}) == 1, "inconsistent device")
            catalogs.append(dict(sid=sid, primary=i == 0, selected=index == 1,
                                 link=link, uris=uris, native=native))
    check(len({urlsplit(c["uris"][0]).username for c in catalogs}) == 3, "devices not isolated")
    return routes, catalogs


def verify(panel, catalogs, mapping=None):
    """Compare raw URI bytes including escaping, fragment and order before any parsing."""
    extras = []
    for c in catalogs:
        enabled = c["selected"] and bool(mapping)
        if c["primary"]:
            check(panel.call("subscriptions/link?id=" + c["sid"])["url"] == c["link"], "vault URL changed")
        uris = panel.links(c["link"])
        check(uris[:3] == c["uris"], "legacy URI changed or reordered")
        view = panel.call(c["link"])
        check(len(uris) == len(view["profiles"]) == (6 if enabled else 3), "variant count")
        check(view["subscription_id"] == c["sid"] and view["name"] == c["native"]["name"], "identity")
        for i, old in enumerate(c["native"]["profiles"]):
            current = copy.deepcopy(view["profiles"][i])
            check(current.pop("transport") == "tcp" and current.pop("route_key"), "legacy transport")
            out = current["client_config"]["outbounds"][0]
            check(out.pop("packet_encoding") == "" and current == old, "native TCP profile changed")
            if not enabled:
                continue
            original, new = urlsplit(uris[i]), urlsplit(uris[i + 3])
            label = unquote(new.fragment)
            check(label.startswith(unquote(original.fragment)) and label.endswith("REALITY"),
                  "appended REALITY label")
            check(new.username == original.username and new.port == mapping[str(original.port)],
                  "changed device or route for REALITY")
            added = view["profiles"][i + 3]
            check(added["seq"] == i + 4 and added["transport"] == "reality" and
                  added["label_ru"] == label and added["route_key"] == view["profiles"][i]["route_key"],
                  "REALITY order or route identity")
            extras.append(uris[i + 3])
    return extras


def client(stack, root, sing, ca, dest, uri, n, native=None):
    parsed = urlsplit(uri)
    q = dict(parse_qsl(parsed.query))
    check(parsed.scheme == "vless" and parsed.hostname == IP and parsed.username and
          q.get("sni") == lab.NAME and q.get("type") == "tcp", "unexpected wire endpoint")
    if native is not None:
        # Keep the outbound exactly as exported by 0.1.2, including its
        # implicit packet encoding. Only add the trust anchor for this lab.
        out = copy.deepcopy(native["client_config"]["outbounds"][0])
        check(out["type"] == "vless" and out["server"] == IP and out["server_port"] == parsed.port and
              out["uuid"] == parsed.username and out["tls"]["enabled"] and
              out["tls"]["server_name"] == lab.NAME and not out["tls"].get("insecure"),
              "native profile and URI disagree")
        out["tls"]["certificate_path"] = ca
    else:
        check(q["security"] == "reality" and q["fp"] == "chrome", "missing REALITY")
        tls = dict(enabled=True, server_name=q["sni"], utls=dict(enabled=True, fingerprint=q["fp"]),
                   reality=dict(enabled=True, public_key=q["pbk"], short_id=q["sid"]))
        out = dict(type="vless", server=IP, server_port=parsed.port,
                   uuid=parsed.username, packet_encoding="xudp", tls=tls)
    listen = lab.port()
    cfg = dict(inbounds=[dict(type="direct", listen=IP, listen_port=listen,
                               override_address=IP, override_port=dest)], outbounds=[out])
    launch(stack, root, [sing, "run", "-c", lab.save(root / f"client-{n}.json", cfg)], listen)
    return listen


def roundtrip(ports):
    for port in ports:
        for proto in ("tcp", "udp"):
            lab.echo(port, proto)


@contextlib.contextmanager
def live_streams(ports):
    # No reconnects. A drop in any one of the nine sockets fails the test.
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.create_connection((IP, p), timeout=4)) for p in ports]
        stopped = threading.Event()
        failed = threading.Event()
        cycles = [0]

        def worker():
            try:
                while not stopped.is_set():
                    for stream in sockets:
                        data = os.urandom(79)
                        stream.sendall(data)
                        check(stream.recv(len(data), socket.MSG_WAITALL) == data, "TCP payload changed")
                    cycles[0] += 1
                    stopped.wait(0.1)
            except Exception:
                failed.set()

        def checkpoint():
            before = cycles[0]
            lab.wait_for(lambda: failed.is_set() or cycles[0] >= before + 2, 8, "existing sessions")
            check(not failed.is_set(), "existing TCP connection dropped")

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        try:
            checkpoint()
            yield checkpoint
            checkpoint()
        finally:
            stopped.set()
            thread.join(5)
            check(not thread.is_alive() and not failed.is_set(), "TCP continuity")


def run(root, stack, old_control, old_edge, new_control, new_edge, sing):
    check(old_control != new_control and old_edge != new_edge, "supply both binary pairs")
    version = sp.check_output([sing, "version"], stderr=sp.DEVNULL, timeout=5)
    check(version.splitlines()[0].split() == [b"sing-box", b"version", b"1.14.9"], "expected sing-box 1.14.9")
    panel = Panel(root)
    dest, canary, socks = lab.port(), lab.port(), lab.port()
    lab.fixture(stack, socketserver.ThreadingTCPServer, lab.EchoTCP, dest)
    lab.fixture(stack, socketserver.ThreadingUDPServer, lab.EchoUDP, dest)
    lab.fixture(stack, socketserver.ThreadingTCPServer, lab.Canary, canary)
    adapter = dict(inbounds=[dict(type="socks", listen=IP, listen_port=socks)], outbounds=[dict(type="direct")])
    launch(stack, root, [sing, "run", "-c", lab.save(root / "socks.json", adapter)], socks)
    status = root / "edge-status.json"

    def start_edge(group, binary, config):
        if status.exists():
            status.unlink()  # a previous process's heartbeat cannot prove readiness
        launch(group, root, [binary, "-config", config], panel.access,
               ARA_GATEWAY_DIR=str(root), ARA_GATEWAY_BIN=sing, ARA_GATEWAY_SNI=lab.NAME,
               ARA_GATEWAY_CA=panel.ca, ARA_GATEWAY_BIND_IP=IP)
        lab.wait_for(lambda: sum(n["state"] == "healthy" for n in lab.load(status).get("nodes", [])) == 2,
                     15, "edge canaries")

    note("0.1.2 HTTPS issuance, two accounts, three devices and named routes")
    with contextlib.ExitStack() as old:
        panel.start(old, old_control)
        routes, catalogs = seed(panel)
        src = (root / "control.db").as_uri() + "?mode=ro"
        with contextlib.closing(sqlite3.connect(src, uri=True)) as db:
            cols = {r[1] for r in db.execute("PRAGMA table_info(subscription_profiles)")}
            check("route_port" in cols and "transport" not in cols, "expected 0.1.2 schema")
        ports = [urlsplit(u).port for u in catalogs[0]["uris"]]
        check(len(set(ports)) == 3 and ports[0] == panel.access and ports[2] == panel.direct, "route ports")
        lab.RESERVED.add(ports[1])
        cfg = dict(access_listen=f"{IP}:{panel.access}", tls_cert=panel.ca, tls_key=panel.key,
                   ca_cert=panel.ca, state_dir=str(root / "state"), status_file=str(status),
                   current_foreign_id="exitnl", quota_bytes=500000000, probe_interval_s=1,
                   stability_window_s=1, probe_timeout_ms=3000, lan_exceptions=[IP + "/32"],
                   local_panel=dict(database=str(root / "control.db"), edge_id="edge", owner="owner"),
                   routes=[dict(listen=f"{IP}:{ports[1]}", exit_id="exitnl"),
                           dict(listen=f"{IP}:{ports[2]}", exit_id="localru")],
                   exits=[dict(id=k, country=c, role=r, priority=1, socks_addr=f"{IP}:{socks}",
                               probe_addr=f"{IP}:{canary}") for k, c, r in
                          (("exitnl", "NL", "foreign"), ("localru", "RU", "ru"))])
        config = lab.save(root / "edge.json", cfg)
        start_edge(old, old_edge, config)
        note("0.1.2 TCP baseline on nine original profiles")
        legacy = [client(stack, root, sing, panel.ca, dest, uri, 3 * j + i, c["native"]["profiles"][i])
                  for j, c in enumerate(catalogs) for i, uri in enumerate(c["uris"])]
        for p in legacy:
            lab.echo(p, "tcp")

    note("0.1.6 same database, original HTTPS URLs, exact URI and native catalog checks")
    panel.start(stack, new_control)
    start_edge(stack, new_edge, config)
    lab.wait_for(lambda: panel.call("client-transports")["state"] == "idle", 10, "inactive gateway")
    verify(panel, catalogs)
    note("original nine client processes after upgrade, TCP and UDP")
    roundtrip(legacy)
    with live_streams(legacy) as checkpoint:
        note("enable gateway without changing any subscription")
        base = gateway_base()
        mapping = panel.set_gateway(base, True)
        verify(panel, catalogs)
        checkpoint()
        note("append REALITY to the first account only, preserving live TCP sessions")

        def select(transport):
            profiles = [dict(p, transport=transport, protocols="vless") for p in routes]
            panel.call("subscriptions/profiles", dict(id=catalogs[0]["sid"], profiles=profiles))

        select("tcp-reality")
        extras = verify(panel, catalogs, mapping)
        check(len(extras) == 6, "expected three additional profiles on two devices")
        checkpoint()
        note("six REALITY profiles, TCP and UDP, continuing original TCP sessions")
        with contextlib.ExitStack() as reality:
            listeners = [client(reality, root, sing, panel.ca, dest, u, i + 9) for i, u in enumerate(extras)]
            roundtrip(listeners)
        checkpoint()
        note("disable gateway with tcp-reality still selected, restore the same REALITY URIs")
        panel.set_gateway(base, False)
        verify(panel, catalogs)
        checkpoint()
        check(panel.set_gateway(base, True) == mapping, "REALITY port registry changed")
        check(verify(panel, catalogs, mapping) == extras, "REALITY credentials changed on restart")
        checkpoint()
        note("remove REALITY from the subscription, then disable its gateway")
        select("tcp")
        verify(panel, catalogs)
        checkpoint()
        panel.set_gateway(base, False)
        verify(panel, catalogs)
        checkpoint()
        for port in mapping.values():
            with socket.socket() as sock:
                sock.settimeout(1)
                check(sock.connect_ex((IP, port)) != 0, "REALITY listener remained open")
        roundtrip(legacy)
    print("PASS 3 unchanged URLs, 9 legacy profiles, 6 REALITY variants, TCP continuity and UDP echo", flush=True)


if __name__ == "__main__":
    if len(sys.argv) != 6:
        raise SystemExit("usage: legacy_wire.py OLD_CONTROL OLD_EDGE NEW_CONTROL NEW_EDGE SING_BOX")
    os.umask(0o077)
    try:
        paths = [str(Path(p).resolve(strict=True)) for p in sys.argv[1:]]
        with tempfile.TemporaryDirectory(prefix="ara-legacy-") as directory, contextlib.ExitStack() as group:
            run(Path(directory).resolve(), group, *paths)
    except Exception as exc:
        # RuntimeError messages from this script and lab helpers are fixed labels.
        print("FAIL", stage, str(exc) if type(exc) is RuntimeError else type(exc).__name__, flush=True)
        raise SystemExit(1)
