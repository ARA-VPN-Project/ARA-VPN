package main

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"aravpn/internal/accesshub"
	"aravpn/internal/controlstore"
	"aravpn/internal/transport"
)

// No listeners, DNS or exit sockets. Command 3 authenticates and waits for
// XUDP metadata which the test never supplies, so nothing can be dialed.
func checkClientMethod(t *testing.T, dp *edgeDatapath, id, pin string, port int, ws, want bool) {
	t.Helper()
	server, raw := revokePipe(t, port)
	_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
	done := make(chan struct{})
	go func() { defer close(done); dp.handleAccess(server, pin) }()
	var client net.Conn = raw
	if ws {
		client = testWSClient(t, raw)
	}
	key := uuidBytes(id)
	wire := append([]byte{0}, key[:]...)
	if _, err := client.Write(append(wire, 0, 3)); err != nil {
		t.Fatal(err)
	}
	var reply [2]byte
	n, err := io.ReadFull(client, reply[:])
	if (err == nil && reply == [2]byte{}) != want || !want && n > 0 {
		t.Fatalf("unexpected VLESS acceptance (ws=%t want=%t)", ws, want)
	}
	if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("handshake timeout")
	}
	_ = raw.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not stop")
	}
}

func TestExplicitConnectionMethods(t *testing.T) {
	t.Setenv("ARA_TRANSIT_DIR", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "control.db")
	st, err := controlstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const addr = "edge.example:10443"
	if _, err := st.AddNodeFull("edge", "RU", "ru", 1, addr, "edge.example"); err != nil {
		t.Fatal(err)
	}
	base := controlstore.SubscriptionProfile{Kind: "transit", NodeID: "edge", IngressAddr: addr, LabelRU: "Правила", LabelEn: "Policy", Protocol: "vless", Protocols: "vless"}
	pin := base
	pin.NodeID, pin.RoutePort = "f", 10444
	sub, _, err := st.ProvisionLocalSubscription("acct", "Demo", "owner", nil, 0, nil, []controlstore.SubscriptionProfile{base, pin})
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := st.ProvisionSubscriptionDevice(sub.ID, "owner", "phone")
	if err != nil {
		t.Fatal(err)
	}
	cfg := edgeTestConfig(t)
	cfg.DeviceUUID = ""
	cfg.TrojanIngress = true
	cfg.AccessListen = "127.0.0.1:10443"
	cfg.Routes = []routeListen{{Listen: "127.0.0.1:10444", ExitID: "f"}}
	cfg.LocalPanel = &localPanelSource{Database: path, EdgeID: "edge", Owner: "owner"}
	cfg.TLSCert, cfg.TLSKey = "/test/cert.pem", "/test/key.pem"
	conf := filepath.Join(dir, "edge.json")
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(conf, b, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadConfig(conf)
	if err != nil || len(loaded.Devices) != 2 {
		t.Fatal("fixture", err)
	}
	dp := newEdgeTestDatapath(t, loaded)
	dp.localPanelVerified.Store(time.Now().UnixNano())
	dp.setGatewayMethods(accesshub.Settings{Hysteria2: true, AnyTLS: true, Reality: true}, true, true)
	d, other := loaded.Devices[0], loaded.Devices[1]
	if d.DeviceID == second.ID {
		d, other = other, d
	}
	ledger := dp.ledgers[d.SubID]
	grantKey := loaded.Subscriptions[0].ProfileBudgets[0]
	update := func(policy, pinned string) {
		t.Helper()
		base.Protocols, pin.Protocols = policy, pinned
		if err := st.SetOwnedSubscriptionProfiles(sub.ID, "owner", []controlstore.SubscriptionProfile{base, pin}); err != nil {
			t.Fatal(err)
		}
		fresh, err := loadConfig(conf)
		if err != nil {
			t.Fatal(err)
		}
		if fresh.localSubscriptionsHash == dp.configSnapshot().localSubscriptionsHash {
			t.Fatal("method change missing from snapshot")
		}
		if err := dp.reloadConfig(fresh); err != nil {
			t.Fatal(err)
		}
		if dp.ledgers[d.SubID] != ledger || fresh.Subscriptions[0].ProfileBudgets[0] != grantKey {
			t.Fatal("connection change replaced the budget")
		}
	}
	keyFor := func(d deviceAuth, method string, port int) string {
		t.Helper()
		for grant, key := range dp.cfg.returns.byGrant {
			if grant.device == d.DeviceID && grant.method == method && grant.port == port {
				return key.String()
			}
		}
		return ""
	}
	bind := func(d deviceAuth, id, method string) revokeFlow {
		t.Helper()
		inbound, client := revokePipe(t, 10443)
		peer, remote := revokePipe(t, 0)
		var authenticated deviceAuth
		var ok bool
		if method == "trojan" {
			authenticated, ok = dp.trojanDevice(sha256.Sum224([]byte(transport.TrojanPassword(id))))
			ok = ok && dp.bindMethod(inbound, authenticated, "", method)
		} else {
			authenticated, ok = dp.bindVLESS(inbound, uuidBytes(id), "", method)
		}
		if !ok || authenticated.DeviceID != d.DeviceID || authenticated.UUID != d.UUID || authenticated.SubID != d.SubID || !dp.attachPeer(inbound, peer) {
			t.Fatal("device identity changed", method)
		}
		return revokeFlow{client, inbound, peer, remote}
	}
	// Legacy vless is a delivery preference and does not silently revoke
	// clients that already received WS, Trojan or a gateway credential.
	tcp := bind(d, d.UUID, "tcp")
	ws := bind(d, d.UUID, "ws")
	trojan := bind(d, d.UUID, "trojan")
	pinned := startRevokeFlow(t, dp, d, "f", 10444)
	hyID, anyID, rID := keyFor(d, "hysteria2", 0), keyFor(d, "anytls", 0), keyFor(d, "reality", 0)
	if hyID == "" || anyID == "" || rID == "" || hyID == anyID || hyID == d.UUID || hyID == keyFor(other, "hysteria2", 0) || hyID == keyFor(d, "hysteria2", 10444) {
		t.Fatal("reused return key")
	}
	hy := bind(d, hyID, "tcp")
	anyTLS := bind(d, anyID, "tcp")
	reality := bind(d, rID, "tcp")
	checkClientMethod(t, dp, d.UUID, "", 10443, true, true)
	checkClientMethod(t, dp, d.UUID, "", 10443, false, true)
	checkClientMethod(t, dp, hyID, "f", 10444, false, false)
	checkClientMethod(t, dp, hyID, "", 10443, true, false)
	// Changing only public access does not require restarting sing-box.
	gw := gatewayFixture(t)
	gw.dp = dp
	render := func() []byte {
		t.Helper()
		_, body, _, err := gw.build(dp.cfg, accesshub.Settings{Base: 30000, Hysteria2: true, AnyTLS: true})
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	before := render()
	update("only:hysteria2,anytls", "only:tcp,ws,reality,anytls,hysteria2")
	if !bytes.Equal(before, render()) {
		t.Fatal("unchanged gateway credentials would cause a restart")
	}
	tcp.closed(t, dp)
	ws.closed(t, dp)
	trojan.closed(t, dp)
	reality.closed(t, dp)
	hy.open(t, dp)
	anyTLS.open(t, dp)
	pinned.open(t, dp)
	if keyFor(d, "reality", 0) != "" || keyFor(d, "hysteria2", 0) != hyID || keyFor(d, "anytls", 0) != anyID {
		t.Fatal("gateway revocation affected retained grants")
	}
	for _, dev := range []deviceAuth{d, other} {
		checkClientMethod(t, dp, dev.UUID, "", 10443, false, false)
		checkClientMethod(t, dp, dev.UUID, "", 10443, true, false)
		checkClientMethod(t, dp, dev.UUID, "f", 10444, false, true)
		checkClientMethod(t, dp, keyFor(dev, "anytls", 0), "", 10443, false, true)
		c, _ := revokePipe(t, 10443)
		if dp.bindMethod(c, dev, "", "trojan") || dp.bindMethod(c, dev, "", "socks") {
			t.Fatal("password bypass")
		}
	}
	checkClientMethod(t, dp, rID, "", 10443, false, false)
	update("only:ws,anytls", "only:trojan")
	hy.closed(t, dp)
	anyTLS.open(t, dp)
	pinned.closed(t, dp)
	checkClientMethod(t, dp, d.UUID, "", 10443, false, false)
	checkClientMethod(t, dp, d.UUID, "", 10443, true, true)
	checkClientMethod(t, dp, hyID, "", 10443, false, false)
	c, _ := revokePipe(t, 10444)
	if !dp.bindMethod(c, d, "f", "trojan") {
		t.Fatal("authorized pinned Trojan denied")
	}
	update("only:tcp,reality", "only:ws")
	anyTLS.closed(t, dp)
	checkClientMethod(t, dp, d.UUID, "", 10443, false, true)
	checkClientMethod(t, dp, d.UUID, "", 10443, true, false)
	checkClientMethod(t, dp, d.UUID, "f", 10444, false, false)
	checkClientMethod(t, dp, d.UUID, "f", 10444, true, true)
	checkClientMethod(t, dp, rID, "", 10443, false, false)
	checkClientMethod(t, dp, keyFor(d, "reality", 0), "", 10443, false, true)
	if keyFor(d, "reality", 0) == rID {
		t.Fatal("revoked gateway alias resurrected")
	}
}

func TestConnectionMethodsOldSchemaAndMalformedGrant(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.db")
	st, err := controlstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	const addr = "edge.example:10443"
	if _, err = st.AddNodeFull("edge", "RU", "ru", 1, addr, "edge.example"); err != nil {
		t.Fatal(err)
	}
	profile := controlstore.SubscriptionProfile{Kind: "transit", NodeID: "edge", IngressAddr: addr, LabelRU: "Правила", LabelEn: "Policy", Protocol: "vless"}
	if _, _, err = st.ProvisionLocalSubscription("acct", "Demo", "owner", nil, 0, nil, []controlstore.SubscriptionProfile{profile}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg := edgeConfig{LocalPanel: &localPanelSource{Database: path, EdgeID: "edge", Owner: "owner"}}
	if _, err = db.Exec("UPDATE subscription_profiles SET protocols='only:unknown'"); err != nil {
		t.Fatal(err)
	}
	if err = cfg.loadLocalSubscriptions(); err != nil || len(cfg.Subscriptions) != 0 {
		t.Fatal("malformed selection allowed", err)
	}
	// Synthetic, disposable fixture only. Edge opens its own read-only view.
	if _, err = db.Exec("ALTER TABLE subscription_profiles DROP COLUMN protocols"); err != nil {
		t.Fatal(err)
	}
	if err = cfg.loadLocalSubscriptions(); err != nil || len(cfg.Subscriptions) != 1 || len(cfg.Subscriptions[0].LocalMethods) != 0 {
		t.Fatal("pre-0.1.3 reader", err)
	}
}

func TestConnectionMethodsGlobalShutdown(t *testing.T) {
	d := deviceAuth{UUID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", DeviceID: "phone", SubID: "sub"}
	cfg := &edgeConfig{LocalPanel: &localPanelSource{}, Subscriptions: []subContext{{SubscriptionID: "sub", PolicyRouting: true, Devices: []deviceAuth{d}, ProfileBudgets: map[int]string{0: "grant"}}}}
	dp := &edgeDatapath{cfg: cfg, devices: map[string]deviceAuth{d.UUID: d}, byDeviceID: map[string]deviceAuth{d.DeviceID: d}, ident: map[net.Conn]string{}}
	dp.localPanelVerified.Store(time.Now().UnixNano())
	dp.publishConfig(cfg)
	dp.hubTrojan.Store(true)
	dp.setGatewayMethods(accesshub.Settings{Reality: true, Hysteria2: true}, true, true)
	key := func(method string) string {
		for grant, id := range cfg.returns.byGrant {
			if grant.method == method {
				return id.String()
			}
		}
		t.Fatal("missing return grant")
		return ""
	}
	flow := func(method string) revokeFlow {
		inbound, client := revokePipe(t, 10443)
		peer, remote := revokePipe(t, 0)
		var ok bool
		if method == "trojan" {
			ok = dp.bindMethod(inbound, d, "", "trojan")
		} else {
			_, ok = dp.bindVLESS(inbound, uuidBytes(key(method)), "", "tcp")
		}
		if !ok || !dp.attachPeer(inbound, peer) {
			t.Fatal("initial method denied", method)
		}
		return revokeFlow{client, inbound, peer, remote}
	}
	raw := startRevokeFlow(t, dp, d, "", 10443)
	tr := flow("trojan")
	reality := flow("reality")
	hy := flow("hysteria2")
	checkClientMethod(t, dp, key("anytls"), "", 10443, false, false)
	dp.hubTrojan.Store(false)
	dp.setGatewayMethods(accesshub.Settings{Hysteria2: true}, true, false)
	tr.closed(t, dp)
	reality.closed(t, dp)
	raw.open(t, dp)
	hy.open(t, dp)
	checkClientMethod(t, dp, key("reality"), "", 10443, false, false)
	dp.setGatewayMethods(accesshub.Settings{Hysteria2: true}, false, false)
	hy.closed(t, dp)
	checkClientMethod(t, dp, key("hysteria2"), "", 10443, false, false)
	raw.open(t, dp)
}
