package manager

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aravpn/internal/backbone"
)

func testPlan(t *testing.T) backbone.Plan {
	t.Helper()
	key := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	p := backbone.Pair{
		Version: 1, Name: "test", LinkID: "link-a", Mode: backbone.Auto, Slot: 5, Port: 51840,
		Edge:   backbone.Peer{IPv4: netip.MustParseAddr("192.0.2.10"), PublicKey: key(1)},
		Exit:   backbone.Peer{IPv4: netip.MustParseAddr("192.0.2.20"), PublicKey: key(2)},
		Subnet: netip.MustParsePrefix("10.77.82.0/28"), Paths: []string{backbone.IPIP, backbone.GRE},
		TCP: []int{20441, 20443}, UDP: []int{20442},
	}
	plan, err := p.Plan()
	if err != nil {
		t.Fatal(err)
	}
	return plan
}
func good() map[string]backbone.Sample {
	up := backbone.Sample{Success: true, OuterUp: true, WGUp: true, Handshake: true, RTT: 5 * time.Millisecond, MTU: 1408}
	return map[string]backbone.Sample{backbone.IPIP: up, backbone.GRE: up}
}
func TestCoordinatedMode(t *testing.T) {
	p := testPlan(t)
	start := time.Unix(100000, 0)
	var edge, exit control
	edge.set(initial(p), start)
	exit.set(initial(p), start)
	for i := 1; i <= 16; i++ {
		now := start.Add(time.Duration(i) * time.Second)
		s := edge.decide(p, backbone.Edge, now, good(), withRoute(exit.current, backbone.Direct), "down", now, nil)
		if i < 16 && (s.Route != backbone.Direct || !s.PeerConfirmed) {
			t.Fatal("moved before failure window", i, s)
		}
		if i == 16 && (s.Route != backbone.IPIP || s.PeerConfirmed) {
			t.Fatal("wrong emergency transition", s)
		}
	}
	now := start.Add(18 * time.Second)
	s := exit.decide(p, backbone.Exit, now, good(), withRoute(edge.current, backbone.IPIP), "", time.Time{}, nil)
	if !s.PeerConfirmed || s.Route != backbone.IPIP {
		t.Fatal(s)
	}
	now = now.Add(2 * time.Second)
	pref := Preference{Hash: p.Hash, Mode: backbone.Auto, Preferred: backbone.GRE}
	edge.change(pref, now)
	s = edge.decide(p, backbone.Edge, now, good(), withRoute(exit.current, backbone.IPIP), "healthy", now, nil)
	if s.Route != backbone.GRE || s.PeerConfirmed {
		t.Fatal("explicit preference ignored", s)
	}
	s = exit.decide(p, backbone.Exit, now, good(), withRoute(edge.current, s.Route), "", time.Time{}, nil)
	if s.Route != backbone.GRE || !s.PeerConfirmed {
		t.Fatal("peer did not follow new standby", s)
	}
	s = edge.decide(p, backbone.Edge, now, good(), withRoute(exit.current, backbone.IPIP), "healthy", now, nil)
	if s.PeerConfirmed || s.Route != backbone.GRE {
		t.Fatal("misleading confirmation, or canary through WG caused a retry")
	}
	pref.Retry = true
	edge.change(pref, now)
	s = edge.decide(p, backbone.Edge, now, good(), withRoute(exit.current, backbone.GRE), "down", now.Add(-time.Second), nil)
	if s.Route != backbone.Direct || s.Emergency || s.PeerConfirmed {
		t.Fatal(s)
	}
}
func TestWithoutPeer(t *testing.T) {
	p := testPlan(t)
	start := time.Unix(100000, 0)
	for _, mode := range []string{backbone.Auto, backbone.Emergency} {
		var c control
		d := initial(p)
		d.Emergency = true
		d.Mode = mode
		c.set(d, start)
		s := c.decide(p, backbone.Exit, start.Add(backbone.ReturnAfter-time.Second), nil, 0, "", time.Time{}, nil)
		if s.Route != "unavailable" || s.PeerConfirmed {
			t.Fatal("premature recovery", s)
		}
		s = c.decide(p, backbone.Exit, start.Add(backbone.ReturnAfter), nil, 0, "", time.Time{}, nil)
		if (s.Route == backbone.Direct) != (mode == backbone.Auto) {
			t.Fatal("lost-both override", mode, s)
		}
		c.set(d, start)
		s = c.decide(p, backbone.Edge, start.Add(5*backbone.ReturnAfter), nil, 0, "", time.Time{}, func() reachability { return nil })
		if s.Route != "unavailable" {
			t.Fatal("Edge lost its guard", s)
		}
	}
}
func TestRecoveryOnSameEndpointOnly(t *testing.T) {
	p := testPlan(t)
	now := time.Unix(100000, 0)
	var c control
	d := initial(p)
	d.Emergency = true
	c.set(d, now)
	observe := func(r reachability) backbone.Status {
		now = now.Add(12 * time.Second)
		return c.decide(p, backbone.Edge, now, good(), withRoute(d, backbone.IPIP), "healthy", now, func() reachability { return r })
	}
	for i := 0; i < 32; i++ {
		if s := observe(reachability{{"tcp", 20441 + i%2*2}: time.Millisecond}); s.Route != backbone.IPIP || s.ReturnSeconds != 180 {
			t.Fatal("flapping ports counted as stable", i, s)
		}
	}
	for i := 0; i < 15; i++ {
		if s := observe(reachability{{"quic", 20442}: 15 * time.Millisecond}); s.DirectHealth != "quic_recovering" || s.DirectRTT == nil || *s.DirectRTT != 15 || s.Route != backbone.IPIP {
			t.Fatal(i, s)
		}
	}
	if s := observe(reachability{{"quic", 20442}: 15 * time.Millisecond}); s.Route != backbone.Direct || s.DirectHealth != "trial" || s.ReturnSeconds != 0 {
		t.Fatal("did not try direct", s)
	}
}
func TestPeerControlIsBounded(t *testing.T) {
	p := testPlan(t)
	for _, word := range []uint32{0, 3, 2 | 256, 1 | 128, 0xff000001, 1 << 16} {
		if _, ok := fromPeer(p, word); ok {
			t.Fatalf("accepted invalid decision %x", word)
		}
	}
	p.Config.Paths = []string{backbone.IPIP}
	if _, ok := fromPeer(p, 1<<16|1); ok {
		t.Fatal("peer selected an absent carrier")
	}
	for _, bad := range []Preference{
		{Hash: "stale", Mode: "direct", Preferred: "ipip"},
		{Hash: p.Hash, Mode: "direct", Preferred: "gre"},
		{Hash: p.Hash, Mode: "emergency", Preferred: "ipip", Retry: true},
		{Hash: p.Hash, Mode: "auto", Preferred: "ipip"},
		{Hash: p.Hash, Mode: "shell", Preferred: "ipip"},
	} {
		if bad.validate(p, false) == nil {
			t.Fatal("accepted", bad)
		}
	}
}
func TestQUICVersionCheck(t *testing.T) {
	q, err := quicQuestion()
	if err != nil || len(q) != 1200 {
		t.Fatal(err)
	}
	b := make([]byte, 35)
	b[0] = 0x80
	b[5], b[18] = 12, 12
	copy(b[6:], q[19:31])
	copy(b[19:], q[6:18])
	b[34] = 1
	if !quicReply(q, b) {
		t.Fatal("version reply rejected")
	}
	for i := 0; i < len(b); i++ {
		if quicReply(q, b[:i]) {
			t.Fatal("truncated", i)
		}
	}
	for _, i := range []int{1, 5, 8, 18, 29, 34} {
		mutated := bytes.Clone(b)
		mutated[i] ^= 1
		if quicReply(q, mutated) {
			t.Fatal("malformed", i)
		}
	}
	if quicReply(q, append(b, 0)) || quicReply(q, q) || quicReply(q, binary.BigEndian.AppendUint32(b, probeVersion)) {
		t.Fatal("invalid VN response accepted")
	}
}
func TestFirewallNarrowScope(t *testing.T) {
	p := testPlan(t).Config
	for _, side := range []string{backbone.Edge, backbone.Exit} {
		rules := firewall(p, side, "test")
		if strings.Contains(rules, " 22 accept") || strings.Contains(rules, "flush") || strings.Contains(rules, "0.0.0.0/0") {
			t.Fatal("broad or unwanted rule")
		}
		for _, dev := range []string{"arao-test-i", "arao-test-g", "araw-test-i", "araw-test-g"} {
			for _, field := range []string{"iifname", "oifname"} {
				if !strings.Contains(rules, "forward "+field+" \""+dev+"\" drop") {
					t.Fatal("forwarding not blocked", field, dev)
				}
			}
		}
	}
	p.RescueSSH = true
	r := firewall(p, backbone.Exit, "test")
	if !strings.Contains(r, "ip saddr 10.77.82.1 ip daddr 10.77.82.2 tcp dport 22 accept") || strings.Contains(r, "ip daddr 192.0.2.20 tcp dport 22") {
		t.Fatal("bad private SSH rule")
	}
}
func TestPlanCLIAndStatusFile(t *testing.T) {
	p := testPlan(t)
	d := t.TempDir()
	f := filepath.Join(d, "west.json")
	args := []string{"plan", "--name", "test", "--link", "link-a", "--slot", "5", "--wg-port", "51840", "--subnet", p.Config.Subnet.String(), "--tcp", "20443,20441", "--udp", "20442", "--edge", p.Config.Edge.IPv4.String(), "--exit", p.Config.Exit.IPv4.String(), "--edge-key", p.Config.Edge.PublicKey, "--exit-key", p.Config.Exit.PublicKey, "--out", f}
	obj, _, err := Run(context.Background(), args)
	if err != nil || obj.(backbone.Plan).Hash != p.Hash {
		t.Fatal(obj, err)
	}
	if _, _, err := Run(context.Background(), args); err == nil {
		t.Fatal("overwrote a plan")
	}
	if _, code, err := Run(context.Background(), []string{"apply", "--config", f, "--side", "edge", "--hash", "wrong"}); err == nil || code == "" {
		t.Fatal("missing hash check")
	}
	if _, _, err := Run(context.Background(), []string{"plan", "--config", f, "--mode", "auto"}); err == nil {
		t.Fatal("ignored flags")
	}
	dir := filepath.Join(d, "test-edge")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s := backbone.Status{Name: "test", Side: "edge", Hash: p.Hash, At: time.Now(), Paths: []backbone.LaneStatus{{Kind: backbone.IPIP}}}
	b, _ := json.Marshal(s)
	path := filepath.Join(dir, "status.json")
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	if ls := ListEdges(d, time.Now().Add(time.Hour)); len(ls) != 1 || ls[0].Route != "stale" || ls[0].Paths[0].State != "stale" {
		t.Fatal(ls)
	}
	if err := os.Chmod(path, 0622); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadStatus(d, "test", "edge"); err == nil {
		t.Fatal("writable status trusted")
	}
	if err := os.Rename(path, path+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".real", path); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadStatus(d, "test", "edge"); err == nil {
		t.Fatal("symlink trusted")
	}
}

func TestPathsAndTransportsObserveDifferentThings(t *testing.T) {
	when := time.Now()
	s := backbone.Status{Emergency: true, Route: backbone.IPIP}
	fresh := when.Add(time.Second)
	if transportHealth(s, "healthy", fresh, when) != "checking" {
		t.Fatal("unconfirmed route")
	}
	s.PeerConfirmed = true
	for _, tc := range []struct {
		probe string
		at    time.Time
		want  string
	}{
		{"healthy", when, "checking"},
		{"healthy", when.Add(-time.Second), "checking"},
		{"healthy", fresh, "healthy"},
		{"down", fresh, "down"},
		{"unknown", time.Time{}, "unknown"},
		{"partial", fresh, "checking"},
		{"ports_changed", time.Time{}, "ports_changed"},
	} {
		if got := transportHealth(s, tc.probe, tc.at, when); got != tc.want {
			t.Errorf("%v: %s", tc, got)
		}
	}
	s.Route = "unavailable"
	if transportHealth(s, "healthy", fresh, when) != "down" {
		t.Fatal("unavailable route cannot be reported healthy")
	}
}

func TestPlanDiscoversLivePortsForChosenLink(t *testing.T) {
	p := testPlan(t)
	f := filepath.Join(t.TempDir(), "status.json")
	args := []string{"plan", "--name", "test", "--link", "link-a", "--slot", "5", "--wg-port", "51840",
		"--subnet", p.Config.Subnet.String(), "--edge", p.Config.Edge.IPv4.String(), "--exit", p.Config.Exit.IPv4.String(),
		"--edge-key", p.Config.Edge.PublicKey, "--exit-key", p.Config.Exit.PublicKey, "--edge-status", f}
	at := time.Now()
	var adapters []map[string]any
	for i, profile := range []string{"trojan", "hysteria2", "vless"} {
		network := "tcp"
		if i == 1 {
			network = "udp"
		}
		adapters = append(adapters, map[string]any{"profile_id": profile, "network": network, "service_port": 20441 + i, "probe_at": at, "state": "healthy"})
	}
	link := map[string]any{"link_id": "link-a", "active": "vless", "preferred": "trojan", "auto": true, "adapters": adapters}
	run := func(at time.Time, valid bool) {
		t.Helper()
		status := map[string]any{"generated_at": at, "nodes": []map[string]any{{"transit": map[string]any{"link_id": "other"}}, {"transit": link}}}
		b, _ := json.Marshal(status)
		if err := os.WriteFile(f, b, 0600); err != nil {
			t.Fatal(err)
		}
		res, _, err := Run(context.Background(), args)
		if valid && (err != nil || res.(backbone.Plan).Hash != p.Hash) || !valid && err == nil {
			t.Fatal(valid, err)
		}
	}
	run(at, true)
	run(at.Add(-time.Hour), false)
	link["link_id"] = "other"
	run(at, false)
	link["link_id"] = "link-a"
	delete(adapters[0], "service_port")
	delete(adapters[0], "network")
	run(at, false)
	if _, _, err := Run(context.Background(), append(args, "--tcp", "20441")); err == nil {
		t.Fatal("mixed source of service ports")
	}
}

func TestRecoveryWindowExpiresWhenProbePolicyDisappears(t *testing.T) {
	p := testPlan(t)
	d := initial(p)
	d.Emergency = true
	var c control
	start := time.Unix(500000, 0)
	c.set(d, start)
	var sample = func() reachability { return reachability{{"tcp", 20443}: 5 * time.Millisecond} }
	for elapsed := 0; elapsed <= 168; elapsed += 12 {
		now := start.Add(time.Duration(elapsed) * time.Second)
		c.decide(p, backbone.Edge, now, good(), withRoute(d, backbone.IPIP), "healthy", now, sample)
	}
	now := start.Add(179 * time.Second)
	got := c.decide(p, backbone.Edge, now, good(), withRoute(d, backbone.IPIP), "ports_changed", time.Time{}, nil)
	if got.Route != backbone.IPIP || got.DirectHealth != "ports_changed" || got.DirectRTT != nil || got.ReturnSeconds != 0 {
		t.Fatal("lost approval", got)
	}
	now = now.Add(3 * time.Second)
	got = c.decide(p, backbone.Edge, now, good(), withRoute(d, backbone.IPIP), "healthy", now, sample)
	if got.Route != backbone.IPIP || got.ReturnSeconds != 180 {
		t.Fatal("stale recovery window was reused", got)
	}
}

func TestStartingEmergencySkipsASuspectStandby(t *testing.T) {
	p := testPlan(t)
	start := time.Unix(700000, 0)
	var c control
	c.set(initial(p), start)
	for _, s := range []int{1, 4, 7, 10, 13} {
		now := start.Add(time.Duration(s) * time.Second)
		view := c.decide(p, backbone.Edge, now, good(), 0, "down", now, nil)
		if view.Route != backbone.Direct {
			t.Fatal("normal grace period", view)
		}
	}
	samples := good()
	delete(samples, backbone.IPIP)
	now := start.Add(16 * time.Second)
	got := c.decide(p, backbone.Edge, now, samples, 0, "down", now, nil)
	if got.Route != backbone.GRE {
		t.Fatal("used an unanswered path for new traffic", got)
	}
	// An already active carrier is still protected against an isolated loss.
	now = now.Add(3 * time.Second)
	got = c.decide(p, backbone.Edge, now, nil, 0, "down", now, nil)
	if got.Route != backbone.GRE {
		t.Fatal("active route lost its grace period", got)
	}
}
