package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"aravpn/internal/controlstore"
)

// All streams use net.Pipe. Only the local listener port is synthesized.
type revokeConn struct {
	net.Conn
	port int
}

func (c *revokeConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: c.port}
}
func revokePipe(t *testing.T, port int) (net.Conn, net.Conn) {
	t.Helper()
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
	return &revokeConn{Conn: local, port: port}, remote
}

type revokeFlow struct{ client, inbound, peer, remote net.Conn }

func startRevokeFlow(t *testing.T, dp *edgeDatapath, d deviceAuth, pin string, port int) revokeFlow {
	t.Helper()
	inbound, client := revokePipe(t, port)
	peer, remote := revokePipe(t, 0)
	if !dp.bindAccess(inbound, d, pin) || !dp.attachPeer(inbound, peer) {
		t.Fatalf("cannot register authorized listener %q:%d", pin, port)
	}
	return revokeFlow{client, inbound, peer, remote}
}
func (f revokeFlow) closed(t *testing.T, dp *edgeDatapath) {
	t.Helper()
	if _, ok := dp.identityFor(f.inbound); ok {
		t.Fatal("revoked client identity survived")
	}
	if dp.attachPeer(f.inbound, f.peer) {
		t.Fatal("late egress dial attached after revocation")
	}
	for _, c := range []net.Conn{f.client, f.remote} {
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("idle socket was not closed: %v", err)
		}
	}
}
func (f revokeFlow) open(t *testing.T, dp *edgeDatapath) {
	t.Helper()
	if _, ok := dp.identityFor(f.inbound); !ok {
		t.Fatal("unaffected listener lost identity")
	}
	for _, c := range []net.Conn{f.client, f.remote} {
		// net.Pipe will refuse to change the deadline of a closed peer.
		if err := c.SetDeadline(time.Time{}); err != nil {
			t.Fatalf("unaffected socket closed: %v", err)
		}
	}
}
func denyRevokeBind(t *testing.T, dp *edgeDatapath, d deviceAuth, pin string, port int) {
	t.Helper()
	c, _ := revokePipe(t, port)
	if dp.bindAccess(c, d, pin) {
		t.Fatalf("unauthorized listener %q:%d accepted", pin, port)
	}
	if _, ok := dp.identityFor(c); ok {
		t.Fatal("denied bind registered identity")
	}
}

func TestRevokeLocalListenerGrantsAndIdleFlows(t *testing.T) {
	t.Setenv("ARA_TRANSIT_DIR", "")
	dir := t.TempDir()
	db := filepath.Join(dir, "control.db")
	st, err := controlstore.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const ingress = "edge.example:10443"
	if _, err = st.AddNodeFull("edge", "RU", "ru", 1, ingress, "edge.example"); err != nil {
		t.Fatal(err)
	}
	policy := controlstore.SubscriptionProfile{Kind: "transit", LabelRU: "Правила", LabelEn: "Policy", NodeID: "edge", IngressAddr: ingress, Protocol: "vless"}
	a, b := policy, policy
	a.NodeID, a.RoutePort = "a", 10444
	b.NodeID, b.RoutePort = "b", 10445
	slots := 2
	sub, _, err := st.ProvisionLocalSubscription("acct", "subscription", "panel", nil, 0, &slots, []controlstore.SubscriptionProfile{policy})
	if err != nil {
		t.Fatal(err)
	}
	cfg := edgeTestConfig(t)
	cfg.DeviceUUID = ""
	cfg.AccessListen = "127.0.0.1:10443"
	cfg.LocalPanel = &localPanelSource{Database: db, EdgeID: "edge", Owner: "panel"}
	cfg.Exits = []exitNode{{ID: "a", Role: "foreign", Country: "NL", Priority: 1}, {ID: "b", Role: "foreign", Country: "US", Priority: 2}}
	cfg.CurrentForeign = "a"
	cfg.Routes = []routeListen{{Listen: "0.0.0.0:10444", ExitID: "a"}, {Listen: "0.0.0.0:10445", ExitID: "b"}}
	path := filepath.Join(dir, "edge.json")
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadConfig(path)
	if err != nil || len(loaded.Devices) != 1 {
		t.Fatalf("load local device: %v", err)
	}
	dp, err := newDatapath(loaded)
	if err != nil {
		t.Fatal(err)
	}
	dp.localPanelVerified.Store(time.Now().UnixNano())
	d := loaded.Devices[0]
	if !loaded.Subscriptions[0].routeAllowed("a") {
		t.Fatal("bad fixture: policy egress must include exit a")
	}
	denyRevokeBind(t, dp, d, "a", 10444)
	viaRules := startRevokeFlow(t, dp, d, "", 10443)
	reload := func() {
		t.Helper()
		fresh, err := loadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		if fresh.localSubscriptionsHash == dp.configSnapshot().localSubscriptionsHash {
			t.Fatal("permissions changed without changing snapshot")
		}
		if err := dp.reloadConfig(fresh); err != nil {
			t.Fatal(err)
		}
	}
	grant := func(profiles ...controlstore.SubscriptionProfile) {
		t.Helper()
		if err := st.SetOwnedSubscriptionProfiles(sub.ID, "panel", profiles); err != nil {
			t.Fatal(err)
		}
		reload()
	}
	grant(policy, a, b)
	viaA := startRevokeFlow(t, dp, d, "a", 10444)
	viaB := startRevokeFlow(t, dp, d, "b", 10445)
	denyRevokeBind(t, dp, d, "a", 10445)
	denyRevokeBind(t, dp, d, "b", 10444)
	denyRevokeBind(t, dp, d, "b", 10446)
	grant(policy, b)
	viaA.closed(t, dp)
	viaB.open(t, dp)
	viaRules.open(t, dp)
	denyRevokeBind(t, dp, d, "a", 10444)
	grant(b)
	viaRules.closed(t, dp)
	viaB.open(t, dp)
	denyRevokeBind(t, dp, d, "", 10443)
	// Revoking one device must not interrupt another on the same budget.
	phone, _, err := st.ProvisionSubscriptionDevice(sub.ID, "panel", "phone")
	if err != nil {
		t.Fatal(err)
	}
	reload()
	phoneDev, ok := dp.lookupUUID(uuidBytes(phone.VlessUUID))
	if !ok {
		t.Fatal("device grant not loaded")
	}
	phoneFlow := startRevokeFlow(t, dp, phoneDev, "b", 10445)
	if err := st.RevokeSubscriptionDevice(sub.ID, "panel", phone.ID); err != nil {
		t.Fatal(err)
	}
	reload()
	phoneFlow.closed(t, dp)
	denyRevokeBind(t, dp, phoneDev, "b", 10445)
	viaB.open(t, dp)
	another := startRevokeFlow(t, dp, d, "b", 10445)
	if err := st.RevokeSubscription(sub.ID); err != nil {
		t.Fatal(err)
	}
	reload()
	viaB.closed(t, dp)
	another.closed(t, dp)
	denyRevokeBind(t, dp, d, "b", 10445)
	if _, ok := dp.lookupUUID(uuidBytes(d.UUID)); ok {
		t.Fatal("revoked subscription still authenticates")
	}
}

func TestRevokeRegistrationRaceAndCredentialChanges(t *testing.T) {
	for _, change := range []string{"revoked", "uuid", "subscription", "expired", "stale", "user", "password"} {
		t.Run(change, func(t *testing.T) {
			d := deviceAuth{DeviceID: "device", SubID: "sub", UUID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", SOCKSUser: "test", SOCKSPass: "fixture"}
			cfg := &edgeConfig{Subscriptions: []subContext{{SubscriptionID: "sub", PolicyRouting: true, ProfileBudgets: map[int]string{0: "grant"}}}}
			if change == "stale" {
				cfg.LocalPanel = &localPanelSource{}
			}
			dp := &edgeDatapath{cfg: cfg, byDeviceID: map[string]deviceAuth{d.DeviceID: d}, ident: map[net.Conn]string{}}
			dp.localPanelVerified.Store(time.Now().UnixNano())
			live := startRevokeFlow(t, dp, d, "", 10443)
			// Simulate a reload after authentication but before outbound dial completes.
			pending, _ := revokePipe(t, 10443)
			if !dp.bindAccess(pending, d, "") {
				t.Fatal("initial bind failed")
			}
			current := d
			switch change {
			case "revoked":
				delete(dp.byDeviceID, d.DeviceID)
			case "uuid":
				current.UUID = "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"
			case "subscription":
				current.SubID = "other"
			case "expired":
				current.ExpiresUnix = time.Now().Unix()
			case "stale":
				dp.localPanelVerified.Store(time.Now().Add(-16 * time.Second).UnixNano())
			case "user":
				current.SOCKSUser = "rotated"
			case "password":
				current.SOCKSPass = "changed"
			}
			if change != "revoked" {
				dp.byDeviceID[d.DeviceID] = current
			}
			denyRevokeBind(t, dp, d, "", 10443)
			if dp.attachPeer(pending, live.peer) {
				t.Fatal("credential was not rechecked before attachment")
			}
			dp.pruneAccess()
			live.closed(t, dp)
			if len(dp.ident) != 0 || len(dp.live) != 0 {
				t.Fatal("revoked identities retained")
			}
		})
	}
}

func TestRevokeLegacyGrantAndUnbind(t *testing.T) {
	d := deviceAuth{DeviceID: "device", SubID: "sub", UUID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}
	dp := &edgeDatapath{
		cfg:        &edgeConfig{Subscriptions: []subContext{{SubscriptionID: "sub", Routes: []string{"a"}}}},
		byDeviceID: map[string]deviceAuth{"device": d}, ident: map[net.Conn]string{},
	}
	denyRevokeBind(t, dp, d, "b", 10445)
	granted := startRevokeFlow(t, dp, d, "a", 10444)
	dp.pruneAccess()
	granted.open(t, dp)
	dp.unbind(granted.inbound)
	if dp.attachPeer(granted.inbound, granted.peer) {
		t.Fatal("late peer attached after unbind")
	}
	dp.bindIdentity(granted.inbound, d)
	if !dp.attachPeer(granted.inbound, granted.peer) {
		t.Fatal("authenticated legacy relay rejected")
	}
}

func TestRevokeWatchReadOnlyCommittedChanges(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	file := filepath.Join(dir, "control db.sqlite")
	db, err := sql.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec("CREATE TABLE test(n INTEGER)"); err != nil {
		t.Fatal(err)
	}
	var w localWatch
	defer w.close()
	if !w.due(ctx, file) || w.db == nil || w.due(ctx, file) {
		t.Fatal("watch should request exactly one startup refresh")
	}
	if _, err := w.db.Exec("INSERT INTO test VALUES(1)"); err == nil {
		t.Fatal("watcher opened writable database")
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("INSERT INTO test VALUES(2)"); err != nil {
		t.Fatal(err)
	}
	if w.due(ctx, file) {
		t.Fatal("watcher observed an uncommitted change")
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if !w.due(ctx, file) || w.due(ctx, file) {
		t.Fatal("committed change not detected once")
	}
	w.full = time.Now().Add(-3 * time.Second)
	if !w.due(ctx, file) {
		t.Fatal("periodic replacement check missing")
	}
	missing := filepath.Join(dir, "not-created.sqlite")
	if !w.due(ctx, missing) {
		t.Fatal("path change missed")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("watcher created database")
	}
}
