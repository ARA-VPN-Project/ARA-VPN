#!/usr/bin/env python3
"""Isolated Debian acceptance. Use ARA_EDGE_BIN, ARA_TEST_SING_BOX_PATH (1.14.9),
ARA_TEST_XRAY_PATH (26.11.9). Local TLS, real TCP+UDP echo, no system changes."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import socketserver
import subprocess as sp
import tempfile
import threading
import time
import uuid

IP = "127.0.0.1"
NAME = "edge.example"
DEVNULL = sp.DEVNULL
SIZES = (43, 1100, 91)
RESERVED = set()
PACKAGED = os.environ.get("ARA_TEST_PACKAGED") == "1"
WAIT = 4 if PACKAGED else 1


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def port(paired=False):
    for _ in range(50):
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            tcp.bind((IP, 0))
            value = tcp.getsockname()[1]
            try:
                udp.bind((IP, value))
            except OSError:
                continue
            ports = {value, value + 1} if paired else {value}
            if value >= 65300 or not RESERVED.isdisjoint(ports):
                continue
            if paired:
                with socket.socket() as other:
                    try:
                        other.bind((IP, value + 1))
                    except OSError:
                        continue
            RESERVED.update(ports)
            return value
    raise RuntimeError("no loopback port")


def save(path, data):
    path.write_text(json.dumps(data))
    return str(path)


def load(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def wait_for(predicate, seconds, stage):
    until = time.monotonic() + seconds * WAIT
    while time.monotonic() < until:
        if predicate():
            return
        time.sleep(0.06)
    raise RuntimeError(stage + " timed out")


def stop(proc):
    with contextlib.suppress(ProcessLookupError):
        os.killpg(proc.pid, signal.SIGTERM)
    try:
        proc.wait(timeout=2 * WAIT)
    except sp.TimeoutExpired:
        pass
    with contextlib.suppress(ProcessLookupError):
        os.killpg(proc.pid, signal.SIGKILL)
    proc.wait(timeout=2 * WAIT)


def start(stack, root, name, cmd, tcp, **variables):
    with (root / (name + ".log")).open("wb") as log:
        proc = sp.Popen(cmd, cwd=root, env={**os.environ, **variables},
                        stdin=DEVNULL, stdout=log, stderr=sp.STDOUT, start_new_session=True)
    stack.callback(stop, proc)

    def listening():
        check(proc.poll() is None, name + " terminated")
        with socket.socket() as s:
            s.settimeout(0.2)
            return s.connect_ex((IP, tcp)) == 0
    wait_for(listening, 5, name)


def reason(root, name):
    # Configuration diagnostics may include keys. Only emit known categories.
    path = root / (name + ".log")
    if not path.exists():
        return "missing process"
    text = path.read_text(errors="replace").lower()
    return ", ".join(item for item in (
        "certificate", "authentication failed", "connection refused", "deadline",
        "reality verification failed", "invalid config", "unknown field", "address already in use",
        "timeout", "unexpected eof", "handshake", "unsupported", "invalid user",
    ) if item in text) or "no matching diagnostic"


class EchoTCP(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        with contextlib.suppress(OSError):
            while True:
                data = self.request.recv(65535)
                if not data:
                    return
                self.request.sendall(data)


class EchoUDP(socketserver.BaseRequestHandler):
    def handle(self):
        msg, sock = self.request
        sock.sendto(msg, self.client_address)


class Canary(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        with contextlib.suppress(OSError):
            self.request.recv(4096)
            self.request.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 6\r\n\r\nCANARY")


def fixture(stack, cls, handler, number):
    srv = stack.enter_context(cls((IP, number), handler))
    threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
    stack.callback(srv.shutdown)


def echo(number, mode):
    udp = mode == "udp"
    kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    with socket.socket(type=kind) as s:
        s.settimeout(4 * WAIT)
        s.connect((IP, number))
        for size in SIZES:
            data = os.urandom(size)
            s.sendall(data)
            reply = s.recv(65535) if udp else s.recv(size, socket.MSG_WAITALL)
            check(reply == data, "payload mismatch")


def sing_client(mode, listen, dest, edge_port, device, ca, status, public):
    tls = dict(enabled=True, server_name=NAME, certificate_path=ca)
    out = dict(type="vless", server=IP, server_port=edge_port, tls=tls)
    if mode in ("trojan", "hysteria2", "anytls"):
        out["type"] = mode
        out["password"] = hashlib.sha256(f"ara/{mode}/v1/{device}".encode()).hexdigest()
        if mode == "anytls":
            out["server_port"] = status["anytls_ports"][str(edge_port)]
    else:
        out.update(uuid=device, packet_encoding="xudp" if mode == "xudp" else "")
        if mode == "ws":
            out["transport"] = dict(type="ws", path="/ara/ws")
        if mode == "reality":
            out["server_port"] = status["reality_ports"][str(edge_port)]
            del tls["certificate_path"]
            tls["utls"] = dict(enabled=True, fingerprint="chrome")
            tls["reality"] = dict(enabled=True, public_key=public["public_key"], short_id=public["short_id"])
    inbound = dict(type="direct", listen=IP, listen_port=listen, override_address=IP,
                   override_port=dest)
    return dict(inbounds=[inbound], outbounds=[out])


def xray_client(mode, listen, dest, edge_port, device, ca, status, public):
    # Xray has its own embedded root bundle. Trust the one-run CA explicitly.
    trust = dict(serverName=NAME, disableSystemRoot=True,
                 certificates=[dict(usage="verify", certificateFile=ca)])
    stream = dict(network="raw", security="tls", tlsSettings=trust)
    remote = edge_port
    if mode == "ws":
        stream.update(network="ws", wsSettings=dict(path="/ara/ws"))
    if mode == "reality":
        remote = status["reality_ports"][str(edge_port)]
        auth = dict(serverName=NAME, fingerprint="chrome", password=public["public_key"],
                    shortId=public["short_id"])
        stream = dict(network="raw", security="reality", realitySettings=auth)
    inbound = dict(listen=IP, port=listen, protocol="tunnel",
                   settings=dict(network="tcp,udp", address=IP, port=dest))
    out = dict(protocol="vless", settings=dict(address=IP, port=remote, id=device, encryption="none"),
               streamSettings=stream)
    return dict(log=dict(loglevel="warning"), inbounds=[inbound], outbounds=[out])


def run(root, stack):
    edge, sing = [str(Path(os.environ[k]).resolve(strict=True)) for k in
                  ("ARA_EDGE_BIN", "ARA_TEST_SING_BOX_PATH")]
    engines = [(sing, "1.14.9")]
    clients = [("sing", ["vless", "xudp", "ws", "trojan", "reality", "hysteria2", "anytls"])]
    if not PACKAGED:
        xray = str(Path(os.environ["ARA_TEST_XRAY_PATH"]).resolve(strict=True))
        engines.append((xray, "26.11.9"))
        clients.insert(0, ("xray", ["vless", "xudp", "ws", "reality"]))
    for executable, version in engines:
        v = sp.check_output([executable, "version"], stderr=DEVNULL, timeout=5 * WAIT)
        check(version in v.splitlines()[0].decode(), "unexpected engine version")
    ca, key = str(root / "cert.pem"), str(root / "key.pem")
    sp.run(["openssl", "req", "-x509", "-nodes", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "1",
            "-subj", "/CN=" + NAME, "-addext", "subjectAltName=DNS:" + NAME,
            "-keyout", key, "-out", ca], stdout=DEVNULL, stderr=DEVNULL, check=True, timeout=10)
    canary, dest = port(), port()
    fixture(stack, socketserver.ThreadingTCPServer, Canary, canary)
    fixture(stack, socketserver.ThreadingTCPServer, EchoTCP, dest)
    fixture(stack, socketserver.ThreadingUDPServer, EchoUDP, dest)
    device, hop = str(uuid.uuid4()), str(uuid.uuid4())
    exit_port = port()
    ingress = dict(type="vless", listen=IP, listen_port=exit_port, users=[dict(uuid=hop)],
                   tls=dict(enabled=True, certificate_path=ca, key_path=key))
    cfg = dict(inbounds=[ingress], outbounds=[dict(type="direct")])
    start(stack, root, "exit", [sing, "run", "-c", save(root / "exit.json", cfg)], exit_port)
    adapter = port()
    out = dict(type="vless", server=IP, server_port=exit_port, uuid=hop, packet_encoding="",
               tls=dict(enabled=True, server_name=NAME, certificate_path=ca))
    cfg = dict(inbounds=[dict(type="socks", listen=IP, listen_port=adapter)], outbounds=[out])
    start(stack, root, "adapter", [sing, "run", "-c", save(root / "adapter.json", cfg)], adapter)
    edge_port, base = port(), port(paired=True)
    cfg = dict(access_listen=f"{IP}:{edge_port}", device_uuid=device, tls_cert=ca, tls_key=key,
               ca_cert=ca, state_dir=str(root / "state"), status_file=str(root / "edge-status.json"),
               current_foreign_id="test", quota_bytes=500000000, probe_interval_s=1,
               stability_window_s=1, probe_timeout_ms=3000, lan_exceptions=[IP + "/32"],
               exits=[dict(id="test", country="NL", role="foreign", priority=1,
                           socks_addr=f"{IP}:{adapter}", probe_addr=f"{IP}:{canary}")])
    save(root / "client-transports.json", dict(base=base, reality=True, hysteria2=True,
                                              anytls=True, trojan=True))
    start(stack, root, "edge", [edge, "-config", save(root / "edge.json", cfg)], edge_port,
          ARA_GATEWAY_DIR=str(root), ARA_GATEWAY_BIN=sing, ARA_GATEWAY_SNI=NAME, ARA_GATEWAY_CA=ca)
    wait_for(lambda: any(n["state"] == "healthy" for n in
                         load(root / "edge-status.json").get("nodes", [])), 15, "canary")
    print("PASS Edge to exit canary", flush=True)
    failures = completed = 0
    try:
        wait_for(lambda: load(root / "client-transports-status.json").get("state") == "running",
                 15, "gateway")
    except RuntimeError:
        print("FAIL gateway readiness", reason(root, "edge"), flush=True)
        failures += 1
    status = load(root / "client-transports-status.json")
    public = load(root / "reality-public.json")
    for kind, modes in clients:
        for mode in modes:
            name = kind + "-" + mode
            with contextlib.ExitStack() as group:
                listen = port()
                try:
                    env = {}
                    if kind == "sing":
                        cfg = sing_client(mode, listen, dest, edge_port, device, ca, status, public)
                        cmd = [sing, "run", "-c"]
                    else:
                        cfg = xray_client(mode, listen, dest, edge_port, device, ca, status, public)
                        cmd = [xray, "run", "-c"]
                        env.update(SSL_CERT_FILE=ca, XRAY_CONE_DISABLED="false" if mode == "xudp" else "true")
                    cmd.append(save(root / (name + ".json"), cfg))
                    start(group, root, name, cmd, listen, **env)
                except (RuntimeError, OSError, KeyError) as error:
                    failures += 1
                    print("FAIL", name, "setup", type(error).__name__, reason(root, name), flush=True)
                    continue
                for protocol in ("tcp", "udp"):
                    try:
                        echo(listen, protocol)
                        completed += 1
                        print("PASS", name, protocol, flush=True)
                    except (RuntimeError, OSError) as error:
                        failures += 1
                        print("FAIL", name, protocol, type(error).__name__, reason(root, name), flush=True)
    if failures == 0:
        expected = completed * sum(SIZES)

        def counted():
            state = load(root / "edge-status.json")
            return state.get("upload_bytes") == state.get("download_bytes") == expected

        wait_for(counted, 6, "Edge accounting")
        print("PASS Edge counted", expected, "bytes each way", flush=True)
    print("FAILED", failures, flush=True)
    return int(failures > 0)


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="ara-ingress-") as work, contextlib.ExitStack() as stack:
        try:
            code = run(Path(work), stack)
        except RuntimeError as err:
            print("FAIL", str(err), reason(Path(work), "edge"), flush=True)
            code = 1
        except Exception as err:
            print("FAIL setup", type(err).__name__, flush=True)
            code = 1
    raise SystemExit(code)
