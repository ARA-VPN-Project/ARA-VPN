"""Exercise the actual unprivileged Control process on the offline test Edge."""
import http.client
import json
import sqlite3
import sys
import time
from pathlib import Path

root = Path("/run/lab")
pair = json.loads((root / "e2e.json").read_text())
digest = json.loads((root / "prepared").read_text())["data"]["hash"]
api_key = (root / "control" / "control.token").read_text().strip()


def api(url, body=None, auth=True, expected=200, section="links"):
    client = http.client.HTTPConnection("127.0.0.1", 21104, timeout=16)
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = "Bearer " + api_key
    try:
        client.request("GET" if body is None else "POST", "/api/v1/" + section + "/" + url,
                       None if body is None else json.dumps(body), headers)
        response = client.getresponse()
        assert response.status == expected, (url, response.status, expected)
        raw = response.read()
        assert b"private_key" not in raw and api_key.encode() not in raw
        return json.loads(raw) if expected == 200 else {}
    finally:
        client.close()


if sys.argv[1] == "plan":
    api("backbones", auth=False, expected=401)
    plan = api("backbone-plan", pair)
    assert plan["observed"] and plan["panel_user"] == "arapairtest"
    assert plan["plan"]["hash"] == digest
    assert plan["status_path"] == str(root / "edge.status")
    assert plan["ssh_peers"] == {"ipip": "10.77.82.2", "gre": "10.77.82.4"}
    api("backbone-plan", dict(pair, udp=[]), expected=400)
    print("PASS panel and CLI agree on service ports, setup and plan hash")
elif sys.argv[1] == "empty":
    assert api("backbones")["pairs"] == []
elif sys.argv[1] == "quota":
    db = root / "control" / "control.db"
    dbconn = sqlite3.connect("file:" + str(db) + "?mode=ro", uri=True)
    try:
        [(subscription,)] = dbconn.execute("SELECT id FROM subscriptions WHERE active=1").fetchall()
    finally:
        dbconn.close()
    body = dict(id=subscription, limits_bytes=int(sys.argv[2]))
    updated = api("quota", body, section="subscriptions")
    assert updated["set"] == subscription
    print("PASS panel updated the fixture quota")
elif sys.argv[1] == "mode":
    body = dict(name="lab", link_id=pair["link_id"], hash=digest,
                preferred=sys.argv[2], mode="auto")
    api("backbone-mode", dict(body, hash="0" * 64), expected=409)
    changed = api("backbone-mode", body)
    assert changed["mode"] == "auto" and changed["preferred"] == sys.argv[2]
    print("PASS panel changed preferred standby through the scoped Unix socket")
else:
    route = sys.argv[1]
    health = sys.argv[2]
    for _ in range(50):
        status, = api("backbones")["pairs"]
        assert status["hash"] == digest and "public_key" not in json.dumps(status)
        if status["route"] == route and status["transport_health"] == health:
            if route in ("ipip", "gre") and health == "healthy":
                if not status["peer_confirmed"]:
                    time.sleep(.25)
                    continue
                assert any(p["kind"] == route and p["rtt_ms"] >= 0
                           for p in status["paths"])
            print("PASS panel observes route", route, "ARA", health)
            break
        time.sleep(.3)
    else:
        raise AssertionError(("panel state", status.get("route"), status.get("transport_health")))
