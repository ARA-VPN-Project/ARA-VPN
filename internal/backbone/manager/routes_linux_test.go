//go:build linux

package manager

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"aravpn/internal/backbone"
)

func TestPairRulesLimitApplicationAndDiagnosticTraffic(t *testing.T) {
	plan := testPlan(t)
	for _, side := range []string{backbone.Edge, backbone.Exit} {
		n := newNetwork(plan, side, "", "")
		ports := []int{20441, 20443, 20442}
		rules := n.selectors()
		if len(rules) != 2*len(ports) {
			t.Fatal(side, rules)
		}
		for i, r := range rules {
			sport, dport := 0, ports[i/2]
			table := strconv.Itoa(plan.Table)
			if i%2 == 0 {
				sport, table = plan.Config.Port+2, "main"
			}
			if side == backbone.Exit {
				sport, dport = dport, sport
			}
			protocol := "tcp"
			if i >= 4 {
				protocol = "udp"
			}
			if r.Priority != plan.Preference+i || r.Dst != n.remote.IPv4.String() || r.Src != "all" || r.IIF != "lo" ||
				r.Sport != sport || r.Dport != dport || r.IPProto != protocol || r.Table != table || r.Protocol != routeProtocol {
				t.Fatalf("%s selector %d exceeds approval: %+v", side, i, r)
			}
			// iproute2 can emit numeric or symbolic tables and either /32
			// notation or a plain address for a host.
			wire := r
			wire.Dst += "/32"
			wire.Protocol = 242
			if table == "main" {
				wire.Table = 254
			} else {
				wire.Table = plan.Table
			}
			buf, e := json.Marshal(wire)
			if e != nil {
				t.Fatal(e)
			}
			var read policyRule
			if json.Unmarshal(buf, &read) != nil || !read.matches(r) {
				t.Fatal("cannot read installed selector", r)
			}
			for _, change := range []func(*policyRule){
				func(r *policyRule) { r.IIF = "eth0" }, func(r *policyRule) { r.Sport++ }, func(r *policyRule) { r.Dport++ },
				func(r *policyRule) { r.Protocol = "static" }, func(r *policyRule) { r.Dst = "0.0.0.0/0" },
				func(r *policyRule) { r.IPProto = "icmp" }, func(r *policyRule) { r.Priority++ }, func(r *policyRule) { r.Table = "other" },
			} {
				altered := read
				change(&altered)
				if altered.matches(r) {
					t.Fatal("unowned rule marked healthy", altered)
				}
			}
		}
		for i, add := range n.rules("add") {
			del := n.rules("del")[i]
			if add[2] != "add" || del[2] != "del" {
				t.Fatal(add, del)
			}
			add[2] = "del"
			if !slices.Equal(add, del) || strings.Contains(strings.Join(add, " "), "default") {
				t.Fatal("mismatched cleanup", add, del)
			}
		}
		n.plan.Config.LinkID = ""
		if len(n.selectors()) != 3 {
			t.Fatal("manual router reserved a diagnostic bypass")
		}
	}
}

func TestSeparatePeersCannotClaimTheSameResources(t *testing.T) {
	plan := testPlan(t)
	for _, side := range []string{backbone.Edge, backbone.Exit} {
		n := newNetwork(plan, side, "", "")
		p := plan.Config
		p.Name = "second"
		p.LinkID = "other"
		p.Slot++
		p.Port += 3
		p.Subnet = netip.MustParsePrefix("10.77.82.16/28")
		if side == backbone.Edge {
			p.Exit.IPv4 = netip.MustParseAddr("198.51.100.40")
		} else {
			p.Edge.IPv4 = netip.MustParseAddr("198.51.100.50")
		}
		if err := n.checkOverlap(p); err != nil {
			t.Fatalf("independent peer on the same service ports: %s", err)
		}
		for _, change := range []func(*backbone.Pair){
			func(x *backbone.Pair) { x.Slot = plan.Config.Slot },
			func(x *backbone.Pair) { x.LinkID = plan.Config.LinkID },
			func(x *backbone.Pair) { x.Port-- },
			func(x *backbone.Pair) { x.Subnet = plan.Config.Subnet },
			func(x *backbone.Pair) { x.UDP = []int{plan.Config.Port + 1} },
			func(x *backbone.Pair) { x.Port = plan.Config.UDP[0] },
			func(x *backbone.Pair) { x.Edge, x.Exit = plan.Config.Edge, plan.Config.Exit },
		} {
			other := p
			change(&other)
			if n.checkOverlap(other) == nil {
				t.Error("accepted a conflicting peer", side)
			}
		}
	}
}
