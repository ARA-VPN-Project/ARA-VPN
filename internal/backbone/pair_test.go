package backbone

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func testPair() Pair {
	key := func(ch byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{ch}, 32)) }
	return Pair{Version: 1, Name: "r1", LinkID: "link-test", Mode: Auto, Slot: 4, Port: 51840,
		Edge: Peer{netip.MustParseAddr("192.0.2.1"), key(1)}, Exit: Peer{netip.MustParseAddr("192.0.2.2"), key(2)},
		Subnet: netip.MustParsePrefix("10.77.82.32/28"), Paths: []string{IPIP, GRE}, TCP: []int{20443, 20441}, UDP: []int{20442}}
}
func TestPairPlanAndEndpoints(t *testing.T) {
	p := testPair()
	a, e := p.Plan()
	if e != nil {
		t.Fatal(e)
	}
	if !slices.Equal(a.Config.TCP, []int{20441, 20443}) || p.TCP[0] != 20443 || a.Table != 51004 || a.Preference != 9128 || len(a.Hash) != 64 {
		t.Fatal("non-canonical plan or input mutation")
	}
	slices.Reverse(p.TCP)
	raw, _ := json.Marshal(p)
	cfg, e := Decode(raw)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := cfg.Plan()
	if a.Hash != b.Hash {
		t.Fatal("port order must not affect hash")
	}
	p.RescueSSH = true
	c, _ := p.Plan()
	if c.Hash == a.Hash {
		t.Fatal("SSH permission missing from hash")
	}
	e1, x1 := p.Lanes(Edge), p.Lanes(Exit)
	if len(e1) != 2 || e1[0].ProbePeer.String() != "10.77.82.34" || e1[1].ProbePeer.String() != "10.77.82.36" {
		t.Fatal(e1)
	}
	used := map[netip.Addr]bool{}
	for i, lane := range e1 {
		if len(lane.Outer) > 15 || len(lane.WG) > 15 || lane.OuterPeer != x1[i].OuterIP || lane.ProbePeer != x1[i].ProbeIP || lane.Port != p.Port+i || x1[i].Port != lane.Port {
			t.Fatal("peers do not agree")
		}
		for _, ip := range []netip.Addr{lane.OuterPeer, lane.OuterIP, lane.ProbeIP, lane.ProbePeer} {
			if used[ip] || !p.Subnet.Contains(ip) {
				t.Fatal(ip)
			}
			used[ip] = true
		}
		if mtu, e := p.MaxMTU(lane, 1500); e != nil || mtu != 1408 {
			t.Fatal(mtu, e)
		}
		if _, e := p.MaxMTU(lane, 1320); e == nil {
			t.Fatal("undersized path")
		}
	}
	p.Paths = []string{GRE}
	if p.Lanes(Edge)[0] != e1[1] {
		t.Fatal("stable identifiers required even when IPIP disabled")
	}
	p.Mode = Emergency
	p.LinkID = ""
	p.MTU = 1312
	if _, err := p.Plan(); err != nil {
		t.Fatal("manual router pair", err)
	}
	if mtu, _ := p.MaxMTU(e1[1], 1500); mtu != 1312 {
		t.Fatal(mtu)
	}
}
func TestPairRejectsUnsafePlans(t *testing.T) {
	raw, _ := json.Marshal(testPair())
	for _, suffix := range []string{`"private_key":"x"`, `"slot":1`, `"SLOT":1`, `"interface":"lo"`, `"version":2`, `"wg_port":53`} {
		if _, e := Decode(append([]byte("{"+suffix+","), raw[1:]...)); e == nil {
			t.Error(suffix)
		}
	}
	for _, s := range []string{"", string(raw) + "{}", strings.Repeat(" ", MaxDocument+1) + string(raw), strings.Replace(string(raw), `"ipv4":`, `"ipv4":"192.0.2.3","ipv4":`, 1)} {
		if _, e := Decode([]byte(s)); e == nil {
			t.Error("accepted ambiguous document")
		}
	}
	for i, mutate := range []func(*Pair){
		func(p *Pair) { p.Mode = "invalid" }, func(p *Pair) { p.LinkID = "" }, func(p *Pair) { p.LinkID = "../test" },
		func(p *Pair) { p.Name = "bad;reboot" }, func(p *Pair) { p.Name = "abcdefghi" }, func(p *Pair) { p.Slot = 0 },
		func(p *Pair) { p.Port = 65534 }, func(p *Pair) { p.MTU = 999 }, func(p *Pair) { p.TCP = []int{22} },
		func(p *Pair) { p.UDP = []int{p.Port + 1} }, func(p *Pair) { p.TCP = []int{p.Port + 2} },
		func(p *Pair) { p.TCP = []int{443, 443} }, func(p *Pair) { p.TCP = nil; p.UDP = nil },
		func(p *Pair) { p.Exit.PublicKey = p.Edge.PublicKey }, func(p *Pair) { p.Exit.IPv4 = p.Edge.IPv4 },
		func(p *Pair) { p.Edge.IPv4 = netip.MustParseAddr("::1") }, func(p *Pair) { p.Exit.IPv4 = p.Subnet.Addr() },
		func(p *Pair) { p.Edge.PublicKey = base64.StdEncoding.EncodeToString(make([]byte, 32)) },
		func(p *Pair) { p.Exit.IPv4 = netip.MustParseAddr("127.0.0.1") }, func(p *Pair) { p.Exit.IPv4 = netip.MustParseAddr("224.0.0.2") },
		func(p *Pair) { p.Subnet = netip.MustParsePrefix("192.0.2.16/28") }, func(p *Pair) { p.Subnet = netip.MustParsePrefix("10.23.3.15/28") },
		func(p *Pair) { p.Paths = []string{GRE, GRE} }, func(p *Pair) { p.Paths = []string{"ipip;shutdown"} }, func(p *Pair) { p.Paths = nil },
	} {
		p := testPair()
		mutate(&p)
		if _, err := p.Plan(); err == nil {
			t.Errorf("accepted invalid case %d", i)
		}
	}
}
func TestStandbyHysteresis(t *testing.T) {
	plan, _ := testPair().Plan()
	var sel Selector
	start := time.Unix(1000000000, 0)
	observe := func(sec int, ipip, gre bool, want string) Status {
		t.Helper()
		s := sel.Observe(plan, Edge, start.Add(time.Duration(sec)*time.Second), map[string]Sample{
			IPIP: {Success: ipip, RTT: 213 * time.Microsecond, OuterUp: true, WGUp: true, Handshake: true},
			GRE:  {Success: gre, RTT: 40 * time.Millisecond, OuterUp: true, WGUp: true, Handshake: true},
		})
		if s.Active != want {
			t.Fatalf("second %d picked %q expected %q", sec, s.Active, want)
		}
		if !ipip && s.Paths[0].RTT != nil {
			t.Fatal("expired ping displayed")
		}
		return s
	}
	observe(0, false, false, "")
	observe(3, true, true, IPIP)
	if s := observe(17, false, true, IPIP); s.Paths[0].State != "suspect" {
		t.Fatal("did not debounce")
	}
	observe(18, false, true, GRE)
	for i := 21; i <= 195; i += 3 {
		observe(i, true, true, GRE)
	}
	observe(198, false, true, GRE)
	if s := observe(201, true, true, GRE); s.Paths[0].RecoverySeconds != 180 {
		t.Fatal("recovery timer did not reset after loss")
	}
	for i := 204; i < 381; i += 3 {
		observe(i, true, true, GRE)
	}
	observe(381, true, true, IPIP)
	observe(396, false, false, "")
	observe(399, false, true, GRE)
	observe(402, true, true, GRE)
	observe(417, true, false, IPIP)
}
func TestEdgeObservationBoundaries(t *testing.T) {
	now := time.Now().UTC()
	check := func(link string, auto bool, first, second, active, reason string, age time.Duration, want string) {
		t.Helper()
		gen := func(id, state string) any {
			return map[string]any{"profile_id": id, "probe_at": now.Add(-age), "state": state}
		}
		tr := map[string]any{"link_id": "one", "auto": auto, "preferred": "a", "active": active, "reason": reason, "adapters": []any{gen("a", first), gen("b", second)}}
		raw, _ := json.Marshal(map[string]any{"generated_at": now, "nodes": []any{map[string]any{"transit": tr}}})
		if got, _ := DirectObservation(bytes.NewReader(raw), link, now); got != want {
			t.Fatal(got, want)
		}
	}
	check("one", true, "down", "healthy", "b", "failover", 0, "healthy")
	check("one", true, "down", "down", "", "unavailable", 0, "down")
	check("one", false, "down", "healthy", "", "unavailable", 0, "down")
	check("one", true, "suspect", "down", "", "", 0, "unknown")
	check("one", true, "quarantined", "down", "", "", 0, "unknown")
	check("one", true, "down", "down", "", "invalid_config", 0, "unknown")
	check("one", true, "down", "down", "", "stale", 0, "unknown")
	check("other", true, "down", "down", "", "", 0, "unknown")
	check("one", true, "down", "down", "", "", 15*time.Second, "unknown")
	check("one", true, "down", "down", "", "", -time.Minute, "unknown")
	var gate DirectGate
	for _, sec := range []int{0, 3, 6, 9, 12, 12, 12} {
		if gate.Update("down", now.Add(time.Duration(sec)*time.Second)) {
			t.Fatal("premature switch")
		}
	}
	gate.Update("unknown", time.Time{})
	for _, sec := range []int{15, 18, 21, 24, 27} {
		if gate.Update("down", now.Add(time.Duration(sec)*time.Second)) {
			t.Fatal("lost continuous-failure constraint")
		}
	}
	if !gate.Update("down", now.Add(30*time.Second)) || !gate.Update("healthy", now.Add(31*time.Second)) {
		t.Fatal("a good probe over WG cannot demonstrate direct recovery")
	}
}

func TestRecoveryRespectsTheActiveAdapterPolicy(t *testing.T) {
	now := time.Now().UTC()
	p := testPair()
	p.TCP = []int{20441, 20443}
	p.UDP = []int{20442}
	read := func(prefer string, auto, legacy bool) DirectReport {
		adapters := []any{}
		for i, id := range []string{"a", "b", "c"} {
			row := map[string]any{"profile_id": id, "probe_at": now, "state": "down"}
			if !legacy {
				row["network"] = []string{"tcp", "udp", "tcp"}[i]
				row["service_port"] = 20441 + i
			}
			if id != prefer && !auto {
				row["state"] = "healthy"
			}
			adapters = append(adapters, row)
		}
		tr := map[string]any{"link_id": "one", "auto": auto, "preferred": prefer, "reason": "unavailable", "adapters": adapters}
		raw, _ := json.Marshal(map[string]any{"generated_at": now, "nodes": []any{map[string]any{"transit": tr}}})
		return ReadDirectReport(bytes.NewReader(raw), "one", now)
	}
	for i, profile := range []string{"a", "b", "c"} {
		r := read(profile, false, false)
		tcp, udp := r.RecoveryPorts(p)
		if r.State != "down" || !slices.Equal(append(tcp, udp...), []int{20441 + i}) || (i == 1) != (len(udp) == 1) {
			t.Fatal("a non-selected port could trigger a direct retry", profile, r, tcp, udp)
		}
	}
	legacy := read("b", false, true)
	if a, b := legacy.RecoveryPorts(p); len(a)+len(b) != 0 {
		t.Fatal("guessed a manual port without metadata")
	}
	automatic := read("a", true, false)
	if a, b := automatic.RecoveryPorts(p); !slices.Equal(a, p.TCP) || !slices.Equal(b, p.UDP) {
		t.Fatal("automatic recovery lost a candidate")
	}
	p.TCP = []int{20441}
	if a, b := automatic.RecoveryPorts(p); len(a)+len(b) != 0 {
		t.Fatal("accepted a port change")
	}
	p.TCP = nil
	if a, b := legacy.RecoveryPorts(p); len(a) > 0 || !slices.Equal(b, p.UDP) {
		t.Fatal("single legacy port should still be usable")
	}
}
