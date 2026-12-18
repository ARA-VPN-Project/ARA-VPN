package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aravpn/core/health"
	"aravpn/core/policy"
	"aravpn/core/transportprofile"
	"aravpn/internal/backbone"
	"aravpn/internal/controlstore"
)

const transitFixture = `{"link_id":"%s","exit_id":"f","adapters":[{"profile_id":"a","socks_addr":"127.0.0.1:31001"},{"profile_id":"b","socks_addr":"127.0.0.1:31002"}]}`

func testTransitSet(t *testing.T) (*edgeDatapath, *transitSet, *controlstore.Store, *controlstore.Link) {
	t.Helper()
	return testTransitWithEndpoints(t, "127.0.0.1:31001", "127.0.0.1:31002", "")
}

func testTransitWithEndpoints(t *testing.T, first, second, canary string) (*edgeDatapath, *transitSet, *controlstore.Store, *controlstore.Link) {
	t.Helper()
	cfg := edgeTestConfig(t)
	cfg.Subscriptions = []subContext{{SubscriptionID: "test", AccountID: "test", Devices: []deviceAuth{{UUID: cfg.DeviceUUID, DeviceID: cfg.DeviceUUID}}}}
	if err := cfg.normalizeSubscriptionContexts(); err != nil {
		t.Fatal(err)
	}
	cfg.LocalPanel = &localPanelSource{EdgeID: "ru", Database: filepath.Join(t.TempDir(), "control.db"), Owner: "owner"}
	cfg.Exits[0].SOCKSAddr = "127.0.0.1:31000"
	if canary != "" {
		cfg.Exits[0].ProbeAddr = canary
		cfg.LANExceptions = []string{"127.0.0.1/32"}
	}
	cfg.Exits = append(cfg.Exits, exitNode{ID: "de", Role: "foreign", Country: "DE", Priority: 2, SOCKSAddr: "127.0.0.1:32000"})
	cfg.StatusFile = filepath.Join(t.TempDir(), "status.json")
	cfg.Policy = policy.DefaultPolicy()
	cfg.Policy.DefaultAction, cfg.Policy.DefaultExitID = policy.ActionForeignExit, "f"
	cfg.StabilityWindowS = 3
	store, err := controlstore.Open(cfg.LocalPanel.Database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	for _, n := range [][3]string{{"ru", "RU", "ru"}, {"f", "NL", "foreign"}, {"de", "DE", "foreign"}} {
		if _, err := store.AddNode(n[0], n[1], n[2], 1); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"a", "b"} {
		p := &transportprofile.Profile{ID: id, NodeID: "f", Role: transportprofile.RoleTransit, Protocol: transportprofile.ProtocolTrojan, Transport: transportprofile.TransportTCP, Security: transportprofile.SecurityTLS, TLS: &transportprofile.TLS{ServerName: "transit.example"}}
		if id == "b" {
			p.Protocol, p.Transport = transportprofile.ProtocolHysteria2, transportprofile.TransportUDP
		}
		if _, err := store.AddTransportProfileWithID(p, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	link, err := store.AddLinkWithOrder("ru", "f", "tcp", 1, nil, controlstore.TransportOrder{ProfileIDs: []string{"a", "b"}, Auto: true})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Setenv("ARA_TRANSIT_DIR", dir)
	deployment := strings.NewReplacer("127.0.0.1:31001", first, "127.0.0.1:31002", second).Replace(fmt.Sprintf(transitFixture, link.ID))
	if err := os.WriteFile(filepath.Join(dir, "f.json"), []byte(deployment), 0600); err != nil {
		t.Fatal(err)
	}
	dp, err := newDatapath(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dp.health["de"].RecordSuccess(time.Now())
	return dp, dp.transit["f"], store, link
}

func TestTransitSameExitTCPUDPManualAndAuto(t *testing.T) {
	dp, s, store, link := testTransitSet(t)
	e := dp.cfg.Exits[0]
	choose := func(want string) {
		t.Helper()
		for _, proto := range []policy.Protocol{policy.ProtoTCP, policy.ProtoUDP} {
			d := policy.Destination{Domain: "www.example", Proto: proto, Port: 443}
			got, dec, err := dp.selectExitFor(d, "", "f")
			if want == "" {
				if err == nil || got.ID != "" {
					t.Fatalf("unavailable route leaked %+v %+v", got, dec)
				}
				continue
			}
			if err != nil || got.ID != "f" || got.Country != "NL" || got.socksEndpoint() != want || got.DNSAddr != e.DNSAddr || dec.ExitID != "f" || dec.DNSScope != "exit:f" {
				t.Fatalf("route changed %+v %+v err=%v", got, dec, err)
			}
		}
	}
	fail := ""
	probe := func() {
		s.probe(context.Background(), e, time.Second, func(path exitNode, _ time.Duration) error {
			if path.ID != e.ID || path.ProbeAddr != e.ProbeAddr || path.ProbeExpect != e.ProbeExpect || path.SOCKSAddr == e.SOCKSAddr {
				t.Errorf("wrong canary route: %+v", path)
			}
			if path.SOCKSAddr == fail {
				return errors.New("sensitive probe response")
			}
			return nil
		})
	}
	choose("")
	probe()
	choose("127.0.0.1:31001")
	original, _, _ := dp.selectExitFor(policy.Destination{Domain: "www.example"}, "", "f")
	fail = "127.0.0.1:31001"
	probe()
	choose("127.0.0.1:31002")
	if original.SOCKSAddr != fail || dp.cfg.Exits[0].SOCKSAddr != "127.0.0.1:31000" {
		t.Fatal("mutated running flow or config")
	}
	if _, _, err := dp.selectExitFor(policy.Destination{IP: netip.MustParseAddr("169.254.169.254")}, "", "f"); err == nil {
		t.Fatal("failover bypassed ACL")
	}
	dp.localPanelVerified.Store(time.Now().UnixNano())
	if _, _, err := dp.selectExitFor(policy.Destination{Domain: "www.example"}, dp.cfg.DeviceUUID, "f"); err == nil {
		t.Fatal("failover created a grant")
	}
	dp.writeStatus()
	raw, err := os.ReadFile(dp.cfg.StatusFile)
	if err != nil {
		t.Fatal(err)
	}
	var status struct {
		Nodes []struct {
			Transit *transitStatus
			State   string
			ProbeMs *float64 `json:"probe_ms"`
		}
	}
	if json.Unmarshal(raw, &status) != nil || len(status.Nodes) != 2 || status.Nodes[0].Transit == nil || status.Nodes[1].Transit != nil ||
		status.Nodes[0].State != "healthy" || status.Nodes[0].ProbeMs == nil || status.Nodes[0].Transit.Reason != "failover" ||
		status.Nodes[0].Transit.Active != "b" || len(status.Nodes[0].Transit.Adapters) != 2 || len(status.Nodes[0].Transit.ApprovedProfileIDs) != 2 ||
		bytes.Contains(raw, []byte("127.0.0.1")) || bytes.Contains(raw, []byte("sensitive")) {
		t.Fatalf("bad status %s", raw)
	}
	pin := func(id string) {
		next, err := store.PlanLinkSelection(link, &id, controlstore.TransportOrder{})
		if err != nil {
			t.Fatal(err)
		}
		link, err = store.ApplyLinkSelection(link, next)
		if err != nil {
			t.Fatal(err)
		}
		probe()
	}
	pin("a")
	choose("") // a failed, b healthy, manual prevents automatic handoff
	pin("b")
	choose("127.0.0.1:31002")
	if s.current(time.Now()).status.Reason != "manual" {
		t.Fatal("manual state missing")
	}
	if err := store.RevokeLink(link.ID); err != nil {
		t.Fatal(err)
	}
	probe()
	choose("")
	if s.current(time.Now()).status.Reason != "invalid_config" {
		t.Fatal("revocation not honored")
	}
}

func TestTransitStabilityStaleAndQuarantine(t *testing.T) {
	_, s, _, _ := testTransitSet(t)
	order := transitOrder{ids: []string{"a", "b"}, automatic: true}
	start := time.Now()
	bad := errors.New("unavailable")
	record := func(seconds int, a, b error, want string) {
		t.Helper()
		now := start.Add(time.Duration(seconds) * time.Second)
		s.record(order, []transitObservation{{at: now, err: a}, {at: now, err: b}}, now)
		if got := s.current(now); got.status.Active != want {
			t.Fatalf("at %d wanted %s got %+v", seconds, want, got)
		}
	}
	record(0, nil, nil, "a")
	record(1, bad, nil, "b")
	record(2, nil, nil, "b")
	record(3, nil, nil, "b")
	if s.current(start.Add(3*time.Second)).status.Reason != "recovering" {
		t.Fatal("no recovery state")
	}
	record(4, bad, nil, "b")
	record(5, nil, nil, "b")
	record(6, nil, nil, "b")
	record(8, nil, nil, "b")
	record(9, nil, nil, "a")
	if v := s.current(start.Add(25 * time.Second)); v.endpoint != "" || v.status.Reason != "stale" || v.state != health.Unknown {
		t.Fatalf("served stale view %+v", v)
	}
	record(26, &ProbeError{Kind: health.FailAuth, Err: bad}, nil, "b")
	record(27, nil, nil, "b")
	record(28, nil, bad, "")
	record(35, nil, nil, "")
	if s.current(start.Add(35 * time.Second)).status.Adapters[0].State != health.Quarantined {
		t.Fatal("quarantine released")
	}
}

func TestTransitRejectsUnstagedChangedAndCrossExitProfiles(t *testing.T) {
	dp, s, _, _ := testTransitSet(t)
	db, err := sql.Open("sqlite", dp.cfg.LocalPanel.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`UPDATE link_transport_options SET profiles_json='["a","unstaged"]'`,
		`UPDATE link_transport_options SET profiles_json='["a","a"]'`,
		`UPDATE link_transport_options SET profiles_json='["b","a"]'`,
		`UPDATE link_transport_options SET profiles_json='["a","b"]'; UPDATE transport_profiles SET node_id='de' WHERE id='b'`,
		`UPDATE transport_profiles SET node_id='f',revoked_at='now' WHERE id='b'`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
		s.probe(context.Background(), dp.cfg.Exits[0], time.Second, func(exitNode, time.Duration) error { t.Error("untrusted path probed"); return nil })
		if got := s.current(time.Now()); got.status.Reason != "invalid_config" || got.endpoint != "" {
			t.Fatalf("invalid path accepted after %s", q)
		}
	}
	if _, err := db.Exec("DELETE FROM link_transport_options"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.readOrder(context.Background()); err != nil || got.automatic || len(got.ids) != 1 || got.ids[0] != "a" {
		t.Fatalf("legacy profile unavailable %+v %v", got, err)
	}
}

func TestTransitProtectedDeploymentOnly(t *testing.T) {
	cfg := edgeTestConfig(t)
	hc := health.DefaultConfig()
	if old, err := loadTransitSets(cfg, "", hc, time.Now()); err != nil || old != nil {
		t.Fatal("legacy behavior changed")
	}
	cfg.LocalPanel = &localPanelSource{Database: filepath.Join(t.TempDir(), "db"), EdgeID: "ru"}
	cfg.SOCKSListen = "127.0.0.1:1080"
	dir := t.TempDir()
	file := filepath.Join(dir, "f.json")
	fixture := fmt.Sprintf(transitFixture, "link")
	reject := func() {
		t.Helper()
		if _, err := loadTransitSets(cfg, dir, hc, time.Now()); err == nil {
			t.Fatal("unsafe deployment accepted")
		}
	}
	for _, addr := range []string{"example.org:31001", "10.0.0.1:31001", "0.0.0.0:31001", "127.0.0.1:53", "127.0.0.1:1080", "127.0.0.1:31002"} {
		if err := os.WriteFile(file, []byte(strings.Replace(fixture, "127.0.0.1:31001", addr, 1)), 0600); err != nil {
			t.Fatal(err)
		}
		reject()
	}
	if err := os.WriteFile(file, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.Exits[0].Backbone = &backbone.Binding{}
	reject()
	cfg.Exits[0].Backbone = nil
	if err := os.Chmod(file, 0666); err != nil {
		t.Fatal(err)
	}
	reject()
	if err := os.Chmod(file, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(file, file+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file+".original", file); err != nil {
		t.Fatal(err)
	}
	reject()
}
