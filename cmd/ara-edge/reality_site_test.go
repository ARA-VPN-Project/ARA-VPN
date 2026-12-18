package main

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"testing"
	"time"

	"aravpn/internal/accesshub"
)

func TestRealitySiteAddressGuard(t *testing.T) {
	// Synthetic DNS answers only. No resolver or connection is opened.
	ip := netip.MustParseAddr("8.8.8.8")
	for _, bad := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "100.64.1.1", "224.0.0.1", "::1", "fc00::1", "fe80::1%test", "::ffff:192.168.10.1", "64:ff9b::a00:1", "2001:db8::1", "2002::1"} {
		if _, err := publicSiteAddress([]netip.Addr{ip, netip.MustParseAddr(bad)}, nil); err == nil {
			t.Errorf("accepted mixed DNS response with %s", bad)
		}
	}
	if _, err := publicSiteAddress([]netip.Addr{ip}, []net.Addr{&net.IPNet{IP: net.IP(ip.AsSlice())}}); err == nil {
		t.Fatal("own interface accepted")
	}
	if _, err := publicSiteAddress(nil, nil); err == nil {
		t.Fatal("empty DNS accepted")
	}
	if actual, err := publicSiteAddress([]netip.Addr{ip}, nil); err != nil || actual != ip {
		t.Fatal("public example rejected")
	}
}

func TestRealitySitePinnedRender(t *testing.T) {
	g := gatewayFixture(t)
	g.bindIP = netip.MustParseAddr("192.0.2.5")
	ip := netip.MustParseAddr("8.8.8.8")
	for _, site := range []struct {
		code, name, address string
		port                int
	}{
		{"google", "www.google.com", ip.String(), 443},
		{"microsoft", "www.microsoft.com", ip.String(), 443},
		{"apple", "www.apple.com", ip.String(), 443},
		{"", g.sni, g.bindIP.String(), 443},
	} {
		g.siteInterfaces = func() ([]net.Addr, error) { return nil, nil }
		g.siteLookup = func(_ context.Context, host string) ([]netip.Addr, error) {
			if site.code == "" || host != site.name+"." {
				t.Fatal("unexpected DNS lookup")
			}
			return []netip.Addr{ip}, nil
		}
		settings := accesshub.Settings{Base: 30443, Reality: true, AnyTLS: true, Hysteria2: true, RealitySite: site.code}
		_, body, descriptor, err := g.build(g.dp.cfg, settings)
		if err != nil {
			t.Fatal(err)
		}
		var public struct {
			Name string `json:"server_name"`
		}
		if json.Unmarshal(descriptor, &public) != nil || public.Name != site.name {
			t.Fatal("descriptor SNI mismatch")
		}
		var config struct {
			Inbounds []struct {
				Type string
				TLS  struct {
					Name    string `json:"server_name"`
					Reality struct {
						Handshake struct {
							Server string
							Port   int `json:"server_port"`
						}
					}
				}
			}
			Outbounds []struct {
				TLS struct {
					Name string `json:"server_name"`
				}
			}
		}
		if json.Unmarshal(body, &config) != nil || len(config.Inbounds) != 6 {
			t.Fatal("invalid render")
		}
		for _, in := range config.Inbounds {
			if in.Type == "vless" {
				hs := in.TLS.Reality.Handshake
				if hs.Server != site.address || hs.Port != site.port || in.TLS.Name != public.Name {
					t.Fatal("inconsistent SNI or target")
				}
			} else if in.TLS.Name != g.sni {
				t.Fatal("changed non-REALITY certificate name")
			}
		}
		for _, out := range config.Outbounds {
			if out.TLS.Name != g.sni {
				t.Fatal("changed internal TLS trust")
			}
		}
	}
}

func TestRealitySiteRefreshWithoutRotation(t *testing.T) {
	g := gatewayFixture(t)
	ip := netip.MustParseAddr("8.8.8.8")
	next := netip.MustParseAddr("8.8.4.4")
	answers := []netip.Addr{ip, next}
	var local []net.Addr
	var failure error
	calls := 0
	g.siteInterfaces = func() ([]net.Addr, error) { return local, nil }
	g.siteLookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		calls++
		if host != "www.google.com." {
			t.Fatal("lookup outside allowed name")
		}
		return answers, failure
	}
	check := func(want netip.Addr, count int) {
		t.Helper()
		name, got, err := g.realityTarget("google")
		if name != "www.google.com" || got != want || err != nil || calls != count {
			t.Fatal("incorrect pinning", count)
		}
	}
	check(ip, 1)
	answers = []netip.Addr{next, ip}
	check(ip, 1)
	g.siteRefresh = time.Time{}
	check(ip, 2)
	answers = []netip.Addr{next}
	g.siteRefresh = time.Time{}
	check(next, 3)
	g.siteRefresh = time.Time{}
	failure = context.DeadlineExceeded
	if _, _, err := g.realityTarget("google"); err == nil || g.siteIP != next {
		t.Fatal("DNS failure changed the active address")
	}
	failure = nil
	answers = []netip.Addr{ip, netip.MustParseAddr("127.0.0.1")}
	if _, _, err := g.realityTarget("google"); err == nil || g.siteIP != next {
		t.Fatal("accepted unsafe replacement")
	}
	g.activeSiteIP = next
	g.last = []byte("previous configuration")
	local = []net.Addr{&net.IPNet{IP: net.IP(next.AsSlice())}}
	answers = []netip.Addr{next}
	if _, _, err := g.realityTarget("google"); err == nil || g.activeSiteIP.IsValid() || len(g.last) > 0 {
		t.Fatal("recursive target remained available for rollback")
	}
	answers = []netip.Addr{ip}
	check(ip, 7)
	if _, _, err := g.realityTarget("custom.example"); err == nil || calls != 7 {
		t.Fatal("unexpected provider accepted")
	}
	if name, addr, err := g.realityTarget("local"); err != nil || name != g.sni || addr.IsValid() || calls != 7 {
		t.Fatal("own site must never query DNS")
	}
}
