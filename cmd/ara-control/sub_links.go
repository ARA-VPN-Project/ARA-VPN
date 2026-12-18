package main

import (
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"aravpn/internal/accesshub"
	"aravpn/internal/controlstore"
	"aravpn/internal/service"
	"aravpn/internal/transport"
)

type exportSet struct{ vless, trojan, hysteria, anyTLS bool }

func linkProtocols(name string) (exportSet, bool) {
	switch name {
	case "vless":
		return exportSet{vless: true}, true
	case "trojan":
		return exportSet{trojan: true}, true
	case "hysteria2":
		return exportSet{hysteria: true}, true
	case "anytls":
		return exportSet{anyTLS: true}, true
	case "mixed":
		return exportSet{vless: true, trojan: true, hysteria: true, anyTLS: true}, true
	case "vless-trojan":
		return exportSet{vless: true, trojan: true}, true
	case "vless-hysteria2":
		return exportSet{vless: true, hysteria: true}, true
	case "vless-anytls":
		return exportSet{vless: true, anyTLS: true}, true
	case "trojan-hysteria2":
		return exportSet{trojan: true, hysteria: true}, true
	default:
		return exportSet{}, false
	}
}

// Parse only the subscription formats produced by the operator panel. No
// arbitrary data, alternate origins, fragments or extra keys enter the QR.
func splitQRFormat(raw string) (base, suffix string, ok bool) {
	if strings.Contains(raw, "#") {
		return "", "", false
	}
	base, q, found := strings.Cut(raw, "?")
	if !found {
		return base, "", true
	}
	if q == "format=links" {
		return base, "?" + q, true
	}
	name, has := strings.CutPrefix(q, "format=links&protocol=")
	if _, ok := linkProtocols(name); !has || !ok {
		return "", "", false
	}
	return base, "?" + q, true
}

func clientEndpoint(p controlstore.SubscriptionProfile) (string, int, bool) {
	host, portText, err := net.SplitHostPort(p.IngressAddr)
	if err != nil || host == "" || p.Protocol != "vless" || p.SNI == "" {
		return "", 0, false
	}
	port, err := strconv.Atoi(portText)
	if p.RoutePort != 0 {
		port = p.RoutePort
	}
	return host, port, err == nil && port > 0 && port <= 65535
}

func clientURI(scheme, credential, host string, port int, query url.Values, label string) string {
	path := ""
	if scheme == "anytls" || scheme == "hysteria2" {
		path = "/"
	}
	u := url.URL{Scheme: scheme, User: url.User(credential), Host: net.JoinHostPort(host, strconv.Itoa(port)), Path: path, RawQuery: query.Encode(), Fragment: label}
	return u.String()
}

func vlessURI(profile service.PublishedProfile, uuid string) string {
	host, port, ok := clientEndpoint(profile.SubscriptionProfile)
	if !ok {
		return ""
	}
	q := url.Values{"security": {"tls"}, "type": {"tcp"}, "encryption": {"none"}, "sni": {profile.SNI}}
	switch profile.Transport {
	case "reality":
		q.Set("security", "reality")
		q.Set("pbk", profile.PublicKey)
		q.Set("sid", profile.ShortID)
		q.Set("fp", "chrome")
	case "ws":
		q.Set("type", "ws")
		q.Set("path", transport.WebSocketPath)
		q.Set("host", profile.SNI)
		q.Set("alpn", "http/1.1")
	}
	return clientURI("vless", uuid, host, port, q, profile.LabelRU)
}

// Requested formats narrow explicit grants. Historical presets previously
// allowed alternate share links, including Trojan on a legacy VLESS route.
func allowedLinkModes(p controlstore.SubscriptionProfile, override string) (exportSet, error) {
	selected, explicit, err := controlstore.SelectedConnections(p.Protocols)
	if err != nil {
		return exportSet{}, err
	}
	choice := override
	if choice == "" {
		choice = p.Protocols
		if explicit {
			choice = "mixed"
		} else if choice == "" {
			choice = "vless"
		}
	}
	modes, _ := linkProtocols(choice)
	if explicit {
		modes.vless = modes.vless && (slices.Contains(selected, "tcp") || slices.Contains(selected, "ws") || slices.Contains(selected, "reality"))
		modes.trojan = modes.trojan && slices.Contains(selected, "trojan")
		modes.hysteria = modes.hysteria && slices.Contains(selected, "hysteria2")
		modes.anyTLS = modes.anyTLS && slices.Contains(selected, "anytls")
	} else if p.Transport == "reality" {
		modes.trojan, modes.hysteria, modes.anyTLS = false, false, false
	}
	return modes, nil
}

// Export each additional protocol once per granted route, independently of
// the number of VLESS variants. Secondary ingress credentials are derived
// only after checking trust, local ownership and per-listener readiness.
func (s *server) subscriptionLinks(svc *service.Service, profs []controlstore.SubscriptionProfile, override, uuid string) ([]string, error) {
	pub, err := svc.PublishedProfiles(profs)
	if err != nil {
		return nil, err
	}
	public := os.Getenv("ARA_SUB_CA") == "system"
	var links []string
	for _, p := range pub {
		if !public && p.Transport != "reality" {
			continue
		}
		modes, err := allowedLinkModes(p.SubscriptionProfile, override)
		if err != nil {
			return nil, err
		}
		if modes.vless {
			if link := vlessURI(p, uuid); link != "" {
				links = append(links, link)
			}
		}
	}
	edge := os.Getenv("ARA_LOCAL_SUB_EDGE")
	if !public || edge == "" || override == "vless" {
		return links, nil
	}
	var local *service.LocalIngress
	var status accesshub.Status
	legacyTrojan := localTrojanEnabled()
	for _, p := range profs {
		modes, err := allowedLinkModes(p, override)
		if err != nil {
			return nil, err
		}
		if !modes.trojan && !modes.hysteria && !modes.anyTLS {
			continue
		}
		if local == nil {
			local = svc.LocalIngress()
			if local == nil {
				break
			}
			status = s.gatewayStatus()
		}
		if !local.Owns(p) {
			continue
		}
		host, port, ok := clientEndpoint(p)
		if !ok {
			continue
		}
		label := func(protocol string) string {
			if override == protocol {
				return p.LabelRU
			}
			return p.LabelRU + " · " + map[string]string{"trojan": "Trojan", "hysteria2": "Hysteria2", "anytls": "AnyTLS"}[protocol]
		}
		if modes.trojan && (legacyTrojan || status.Trojan && slices.Contains(status.TLS, port)) {
			q := url.Values{"security": {"tls"}, "type": {"tcp"}, "sni": {p.SNI}}
			links = append(links, clientURI("trojan", transport.TrojanPassword(uuid), host, port, q, label("trojan")))
		}
		q := url.Values{"sni": {p.SNI}}
		if modes.hysteria && status.Hysteria[port] {
			links = append(links, clientURI("hysteria2", accesshub.HysteriaPassword(uuid), host, port, q, label("hysteria2")))
		}
		if modes.anyTLS {
			if mapped := status.AnyTLS[port]; mapped > 0 && mapped <= 65535 && mapped != port {
				links = append(links, clientURI("anytls", accesshub.AnyTLSPassword(uuid), host, mapped, q, label("anytls")))
			}
		}
	}
	return links, nil
}
