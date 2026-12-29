#!/usr/bin/env python3
"""Real sing-box adapters, an issued profile and a canary reachable from Exit only."""
import contextlib, json, os, sqlite3, ssl, socket, socketserver, struct, sys, time, uuid
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
sys.path.insert(0,str(Path(__file__).resolve().parent))
import ingress_next as lab
import large_transfer
import revoke_next as wire

root=Path("/run/lab")
st=root/"control"
db=st/"control.db"
link=json.loads((st/"link.json").read_text())
status=root/"edge.status"
def save(p,v):
    p.write_text(json.dumps(v))
def load(p):
    return json.loads(p.read_text())

def plan():
    params=load(root/"params.json")
    params.update(tcp=[],udp=[],link_id=link["id"])
    by_profile={}
    for file in (st/"staged/edge").glob("*.json"):
        ob=load(file)["outbounds"][0]
        proto=ob["type"]
        kind="udp" if proto=="hysteria2" else "tcp"
        params[kind].append(ob["server_port"])
        pid=next(pid for pid in link["profile_ids"] if pid in file.name)
        by_profile[pid]=proto
    assert {k:len(params[k]) for k in ("tcp","udp")}=={"tcp":2,"udp":1}
    print("Staged ports",params["tcp"],params["udp"])
    save(root/"e2e.json",params)
    save(root/"profiles.json",by_profile)
    cfg=dict(access_listen="127.0.0.1:21101",tls_cert=str(root/"cert.pem"),tls_key=str(root/"key.pem"),
        ca_cert=str(root/"cert.pem"),state_dir=str(root/"state"),status_file=str(status),
        current_foreign_id="exit",quota_bytes=500000000,probe_interval_s=1,stability_window_s=2,
        probe_timeout_ms=1400,lan_exceptions=["127.0.0.1/32"],
        local_panel=dict(database=str(db),edge_id="edge",owner="owner"),
        routes=[dict(listen="127.0.0.1:21102",exit_id="exit")],
        exits=[dict(id="exit",country="NL",role="foreign",priority=1,
            socks_addr="127.0.0.1:21560",probe_addr="127.0.0.1:21801")])
    save(root/"edge.json",cfg)

def watch_state(pattern):
    allp=load(root/"profiles.json")
    expected = {
        "healthy": {"hysteria2", "vless", "trojan"},
        "udp": {"hysteria2"},
        "tcp": {"vless", "trojan"},
        "down": set(),
    }[pattern]
    order = [allp[pid] for pid in link["profile_ids"]]
    assert order == ["hysteria2", "vless", "trojan"]
    wanted = {p: "healthy" if p in expected else "down" for p in order}
    first = next((p for p in order if p in expected), None)
    states, active = {}, None
    for _ in range(55):
        if status.exists():
            s = load(status)
            transit = next(n["transit"] for n in s["nodes"] if n["id"] == "exit")
            states = {allp[x["profile_id"]]: x["state"] for x in transit["adapters"]}
            active = allp.get(transit.get("active"))
            if states == wanted and active == first and transit["auto"]:
                print("Verified Edge probes", states, "active", active)
                return
        time.sleep(.5)
    print("No matching samples", states, "active", active, "expected", wanted, first)
    raise SystemExit(1)

received=root/"delivered"
class CountTCP(lab.EchoTCP):
    def handle(self):
        # A TCP handshake alone is not a delivered client payload.
        self.request.settimeout(5)
        try:
            if not self.request.recv(1, socket.MSG_PEEK):
                return
        except OSError:
            return
        with received.open("ab") as f:f.write(b"t")
        super().handle()
class CountUDP(lab.EchoUDP):
    def handle(self):
        with received.open("ab") as f:f.write(b"u")
        super().handle()

def usage():
    with contextlib.closing(sqlite3.connect("file:"+str(db)+"?mode=ro",uri=True)) as conn:
        return conn.execute("SELECT COALESCE(SUM(bytes),0),COALESCE(SUM(ru_bytes),0),COALESCE(SUM(foreign_bytes),0) FROM subscription_activity").fetchone()

def client(blocked=False, limited=False):
    initial=usage()
    count=received.stat().st_size if received.exists() else 0
    with contextlib.closing(sqlite3.connect("file:"+str(db)+"?mode=ro",uri=True)) as conn:
        device=uuid.UUID(conn.execute("SELECT vless_uuid FROM devices WHERE account_id='fixture'").fetchone()[0])
    tls=ssl.create_default_context(cafile=str(root/"cert.pem"))
    with contextlib.ExitStack() as stack:
        for mode in (1,2):
            pair=wire.open_session(stack,tls,21102,device,21802,mode)
            if blocked or limited:
                # A VLESS UDP association is acknowledged before the first
                # datagram is routed. Check the actual payload on both ends.
                if pair:
                    try:
                        wire.ping(pair)
                    except (EOFError,ConnectionError,TimeoutError,ssl.SSLEOFError):
                        pass
                    else:
                        raise AssertionError("unexpected client delivery")
            else:
                assert pair
                for _ in range(3):wire.ping(pair)
                if mode == 2:
                    # An ordinary UDP payload can exceed one QUIC datagram.
                    # Verify reassembly on both legs with a real VLESS client.
                    data = os.urandom(1350)
                    packet = struct.pack("!H", len(data)) + data
                    pair[0].sendall(packet)
                    assert wire.exact(pair[0], len(packet)) == packet
    if limited:
        time.sleep(.5)
        assert received.stat().st_size==count,"a limited payload reached Exit"
        assert usage() == initial and initial[0] > 1, "quota accounting changed"
        print("PASS exhausted subscription could not exchange TCP or UDP payloads")
        return
    if blocked:
        time.sleep(.5)
        assert received.stat().st_size==count,"a blocked payload reached Exit"
        assert "BLOCK by policy" in (root/"data.log").read_text()
        print("PASS no payload delivered to Exit while all routes down")
        return
    for _ in range(42):
        data=usage()
        if data[0]-initial[0]>=2*3*127*2:
            break
        time.sleep(.2)
    assert data[0]>initial[0] and data[1]==0 and data[0]==data[2],(initial,data)
    assert received.stat().st_size>=count+4,"TCP and UDP did not reach Exit"
    print("Usage charged for the same subscription",data[0],"bytes")
    print("PASS authenticated VLESS/TLS client via Edge, Exit TCP and UDP echoes")

if sys.argv[1]=="prepare":plan()
elif sys.argv[1]=="serve":
    with contextlib.ExitStack() as stack:
        lab.fixture(stack,socketserver.ThreadingTCPServer,lab.Canary,21801)
        lab.fixture(stack,socketserver.ThreadingTCPServer,large_transfer.https_echo(root),large_transfer.PORT)
        lab.fixture(stack,socketserver.ThreadingTCPServer,CountTCP,21802)
        lab.fixture(stack,socketserver.ThreadingUDPServer,CountUDP,21802)
        while True:time.sleep(60)
elif sys.argv[1]=="client":client()
elif sys.argv[1]=="hy-https":large_transfer.check_hysteria(root)
elif sys.argv[1]=="blocked":client(True)
elif sys.argv[1]=="limited":client(limited=True)
else:watch_state(sys.argv[1])
