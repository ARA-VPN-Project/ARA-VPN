//go:build linux

package manager

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"aravpn/internal/backbone"
)

// Use the same selectors for setup, audit and cleanup. An occupied priority
// alone is not proof that packets still follow the approved policy.
type policyRule struct {
	Priority               int
	Src, Dst, IIF, IPProto string
	Sport, Dport           int
	Table, Protocol        any
}

func (n *network) selectors() []policyRule {
	var out []policyRule
	p := n.plan.Config
	for i, ports := range [][]int{p.TCP, p.UDP} {
		for _, port := range ports {
			// iif lo confines selection to local programs. Forwarded packets
			// from a router's LAN cannot match this rule.
			add := func(table string, sport int) {
				r := policyRule{Priority: n.plan.Preference + len(out), Src: "all", Dst: n.remote.IPv4.String(),
					IIF: "lo", IPProto: []string{"tcp", "udp"}[i], Sport: sport, Dport: port, Table: table, Protocol: routeProtocol}
				if n.side == backbone.Exit {
					r.Sport, r.Dport = r.Dport, r.Sport
				}
				out = append(out, r)
			}
			// Only the reserved diagnostic tuple uses the physical path.
			if p.LinkID != "" {
				add("main", p.Port+2)
			}
			add(n.table(), 0)
		}
	}
	return out
}

func (r policyRule) matches(want policyRule) bool {
	table := fmt.Sprint(r.Table)
	if table == "254" {
		table = "main"
	}
	return r.Priority == want.Priority && r.Src == "all" && strings.TrimSuffix(r.Dst, "/32") == want.Dst &&
		r.IIF == want.IIF && r.IPProto == want.IPProto && r.Sport == want.Sport && r.Dport == want.Dport &&
		table == want.Table && fmt.Sprint(r.Protocol) == routeProtocol
}

func (n *network) rules(action string) [][]string {
	var out [][]string
	for _, r := range n.selectors() {
		args := []string{"-4", "rule", action, "pref", strconv.Itoa(r.Priority), "iif", "lo", "to", r.Dst + "/32", "ipproto", r.IPProto}
		if r.Sport != 0 {
			args = append(args, "sport", strconv.Itoa(r.Sport))
		}
		if r.Dport != 0 {
			args = append(args, "dport", strconv.Itoa(r.Dport))
		}
		out = append(out, append(args, "lookup", fmt.Sprint(r.Table), "protocol", routeProtocol))
	}
	return out
}

func (n *network) routeDev(path string) string {
	for _, l := range n.plan.Config.Lanes(n.side) {
		if path == l.Kind {
			return l.WG
		}
	}
	return ""
}

func (n *network) routeArgs(action, dev string) []string {
	return []string{"-4", "route", action, n.remote.IPv4.String() + "/32", "dev", dev, "src", n.local.IPv4.String(), "table", n.table(), "metric", "40", "proto", routeProtocol}
}

type hostRoute struct {
	Type, Dst, Dev, PrefSrc string
	Protocol, Table         any
	Metric                  int
}

// Interface health can stay green while an unrelated network reload removes
// a host route. Restore only missing owned entries. Never flush a table or
// overwrite a replacement installed by another service.
func (n *network) auditRoutes(ctx context.Context) error {
	var routes []hostRoute
	if err := ipJSON(ctx, &routes, "route", "show", "table", "all", "exact", n.remote.IPv4.String()+"/32"); err != nil {
		return err
	}
	guard, active := false, false
	dev := n.routeDev(n.route)
	conflict := errors.New("unexpected pair route / проверьте маршруты пары")
	for _, r := range routes {
		if fmt.Sprint(r.Table) != n.table() {
			continue
		}
		if fmt.Sprint(r.Protocol) != routeProtocol || strings.TrimSuffix(r.Dst, "/32") != n.remote.IPv4.String() {
			return conflict
		}
		switch {
		case n.route != backbone.Direct && r.Type == "unreachable" && r.Metric == 42760 && !guard:
			guard = true
		case dev != "" && (r.Type == "" || r.Type == "unicast") && r.Metric == 40 && r.Dev == dev && r.PrefSrc == n.local.IPv4.String() && !active:
			active = true
		default:
			return conflict
		}
	}
	if n.route != backbone.Direct && !guard {
		if err := execute(ctx, ip, n.guard("add")...); err != nil {
			return err
		}
	}
	if dev != "" && !active {
		return execute(ctx, ip, n.routeArgs("add", dev)...)
	}
	return nil
}
