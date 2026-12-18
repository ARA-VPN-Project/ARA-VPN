package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"aravpn/core/transportprofile"
	"aravpn/internal/accesshub"
)

var errUnsafeSite = errors.New("REALITY site unavailable / сайт REALITY недоступен")

// Refuse a mixed public/private DNS answer as a whole. The engine is handed
// only one verified literal, never a hostname that could resolve differently.
func publicSiteAddress(answers []netip.Addr, local []net.Addr) (netip.Addr, error) {
	if len(answers) == 0 {
		return netip.Addr{}, errUnsafeSite
	}
	for _, addr := range answers {
		if !accesshub.PublicRealityIP(addr) {
			return netip.Addr{}, errUnsafeSite
		}
		for _, entry := range local {
			if network, ok := entry.(*net.IPNet); ok && network.IP.Equal(net.IP(addr.AsSlice())) {
				return netip.Addr{}, errUnsafeSite
			}
		}
	}
	return answers[0].Unmap(), nil
}

// Only the Edge resolves a fixed, explicitly applied provider. The operator
// panel and CLI never contact a site. Refresh a pinned address periodically,
// retaining it through round-robin changes as long as it remains advertised.
func (g *gateway) realityTarget(provider string) (string, netip.Addr, error) {
	name, err := transportprofile.RealitySite(provider)
	if err != nil {
		return "", netip.Addr{}, err
	}
	if name == "" {
		g.siteName, g.siteIP, g.siteRefresh = "", netip.Addr{}, time.Time{}
		return g.sni, netip.Addr{}, nil
	}
	pinned := name == g.siteName && g.siteIP.IsValid()
	if pinned && time.Now().Before(g.siteRefresh) {
		return name, g.siteIP, nil
	}
	interfaces := g.siteInterfaces
	if interfaces == nil {
		interfaces = net.InterfaceAddrs
	}
	local, err := interfaces()
	if err != nil {
		return "", netip.Addr{}, errUnsafeSite
	}
	if g.activeSiteIP.IsValid() {
		if _, err := publicSiteAddress([]netip.Addr{g.activeSiteIP}, local); err != nil {
			// A previously public target became an address on this host.
			// Do not keep a recursive process or use it for rollback.
			g.stop()
			g.last = nil
			g.activeSiteIP = netip.Addr{}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	lookup := g.siteLookup
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	answers, err := lookup(ctx, name+".")
	if err != nil {
		return "", netip.Addr{}, errUnsafeSite
	}
	ip, err := publicSiteAddress(answers, local)
	if err != nil {
		return "", netip.Addr{}, err
	}
	if pinned {
		for _, addr := range answers {
			if addr.Unmap() == g.siteIP {
				ip = g.siteIP
				break
			}
		}
	}
	g.siteName, g.siteIP, g.siteRefresh = name, ip, time.Now().Add(10*time.Minute)
	return name, ip, nil
}
