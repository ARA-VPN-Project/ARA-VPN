package main

import (
	"aravpn/internal/accesshub"
	"aravpn/internal/portguard"
	"net"
	"slices"
)

func (g *gateway) portInventory(c *edgeConfig, st *accesshub.Status) {
	st.BindIPs = map[int]string{}
	st.Reserved = nil
	st.AdapterOwners = map[string]string{}
	for i, p := range st.TLS {
		addr := c.AccessListen
		if i > 0 {
			addr = c.Routes[i-1].Listen
		}
		host, _, _ := net.SplitHostPort(addr)
		st.BindIPs[p] = g.listenerIP(host)
	}
	_ = st.Reserved.AddTCP(c.SOCKSListen, portguard.Socks)
	for _, e := range c.Exits {
		addr := e.socksEndpoint()
		if b, err := portguard.Parse(addr, portguard.Adapter); err == nil && net.ParseIP(b.Host).IsLoopback() {
			st.AdapterOwners[addr] = e.ID
		}
		_ = st.Reserved.Adapter(addr)
	}
	if g.dp != nil {
		for _, set := range g.dp.transit {
			for _, a := range set.adapters {
				_ = st.Reserved.Adapter(a.addr)
				st.AdapterOwners[a.addr] = set.exitID
			}
		}
	}
	slices.SortFunc(st.Reserved, func(a, b portguard.Binding) int {
		if a.Port != b.Port {
			return a.Port - b.Port
		}
		if a.Host < b.Host {
			return -1
		}
		if a.Host > b.Host {
			return 1
		}
		return 0
	})
}
