// Package manager owns only the devices, policy rule and private nftables
// table of an explicitly installed WireGuard pair.
package manager

import (
	"fmt"
	"strings"

	"aravpn/internal/backbone"
)

func tableName(p backbone.Pair) string { return "ara_pair_" + p.Name }

// Build complete private chains in one nft transaction. Never flush the
// host firewall and never add a blanket permission to a physical interface.
// Later chains (including a host's default deny policy) still apply.
func firewall(p backbone.Pair, side, token string) string {
	var buf strings.Builder
	table := tableName(p)
	fmt.Fprintf(&buf, "create table inet %s { comment \"ara-%s\"; }\n", table, token)
	add := func(chain, format string, args ...any) {
		fmt.Fprintf(&buf, "add rule inet %s %s %s\n", table, chain, fmt.Sprintf(format, args...))
	}
	for _, hook := range []string{"input", "output", "forward"} {
		fmt.Fprintf(&buf, "add chain inet %s %s { type filter hook %s priority -145; policy accept; }\n", table, hook, hook)
	}
	here, there := p.Peers(side)
	local, remote := here.IPv4, there.IPv4
	// Only the selected host, protocol, direction and service port may enter.
	// Outer carriers must never transport application or forwarding traffic.
	for _, lane := range p.Lanes(side) {
		for _, dev := range []string{lane.Outer, lane.WG} {
			add("forward", "iifname %q drop", dev)
			add("forward", "oifname %q drop", dev)
		}
		add("input", "iifname %q ip saddr %s ip daddr %s udp sport %d udp dport %d accept", lane.Outer, lane.OuterPeer, lane.OuterIP, lane.Port, lane.Port)
		add("input", "iifname %q drop", lane.Outer)
		add("input", "udp dport %d drop", lane.Port)
		add("output", "oifname %q ip saddr %s ip daddr %s udp sport %d udp dport %d accept", lane.Outer, lane.OuterIP, lane.OuterPeer, lane.Port, lane.Port)
		add("output", "oifname %q drop", lane.Outer)
		add("output", "udp sport %d drop", lane.Port)

		probePort := p.Port + 2
		add("input", "iifname %q ip saddr %s ip daddr %s udp sport %d udp dport %d accept", lane.WG, lane.ProbePeer, lane.ProbeIP, probePort, probePort)
		add("output", "oifname %q ip saddr %s ip daddr %s udp sport %d udp dport %d accept", lane.WG, lane.ProbeIP, lane.ProbePeer, probePort, probePort)
		inPort, outPort := "sport", "dport"
		if side == backbone.Exit {
			inPort, outPort = outPort, inPort
		}
		if p.RescueSSH {
			// Only the peer's private tunnel address may reach an already listening
			// SSH daemon. Never edit sshd or alter the public administration route.
			add("input", "iifname %q ip saddr %s ip daddr %s tcp %s 22 accept", lane.WG, lane.ProbePeer, lane.ProbeIP, inPort)
			add("output", "oifname %q ip saddr %s ip daddr %s tcp %s 22 accept", lane.WG, lane.ProbeIP, lane.ProbePeer, outPort)
		}
		for i, ports := range [][]int{p.TCP, p.UDP} {
			proto := []string{"tcp", "udp"}[i]
			for _, port := range ports {
				add("input", "iifname %q ip saddr %s ip daddr %s %s %s %d accept", lane.WG, remote, local, proto, inPort, port)
				add("output", "oifname %q ip saddr %s ip daddr %s %s %s %d accept", lane.WG, local, remote, proto, outPort, port)
			}
		}
		add("input", "iifname %q drop", lane.WG)
		add("output", "oifname %q drop", lane.WG)
	}
	if side == backbone.Edge && p.LinkID != "" && len(p.UDP) > 0 {
		// Only replies from the reviewed Hysteria2 ports may reach the
		// diagnostic socket on the physical address. It never replies.
		for _, port := range p.UDP {
			add("input", "ip saddr %s ip daddr %s udp sport %d udp dport %d accept", remote, local, port, p.Port+2)
		}
		add("input", "ip daddr %s udp dport %d drop", local, p.Port+2)
	}
	add("input", "ip daddr %s drop", p.Subnet)
	add("output", "ip daddr %s drop", p.Subnet)
	add("output", "ip saddr %s drop", p.Subnet)
	add("forward", "ip daddr %s drop", p.Subnet)
	add("forward", "ip saddr %s drop", p.Subnet)
	return buf.String()
}
