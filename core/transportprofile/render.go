package transportprofile

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
)

// Renderer for the pinned sing-box engine (third_party.lock.json: 1.14.9).
// Output shapes mirror the lab-validated configs of
// tests/transport/transport_matrix.sh (vless/hysteria2) extended with the
// trojan schema (https://sing-box.sagernet.org/configuration/outbound/trojan/):
// server, server_port, password, tls. Engine-schema compatibility is a lab
// gate: render + `sing-box check` + traffic test, never a doc claim. No
// custom wire/crypto code lives here — sing-box remains the only crypto
// endpoint (docs/SECURITY.md).

// Credential holds the protocol credentials in memory only. It is never
// logged, never marshalled into profile JSON and only rendered into 0600
// engine configs.
type Credential struct {
	// UUID authenticates vless.
	UUID string `json:"-"`
	// Password authenticates trojan and hysteria2.
	Password          string `json:"-"`
	RealityPrivateKey string `json:"-"`
}

// Endpoint is the remote (server side) address of the hop.
type Endpoint struct {
	Host string
	Port int
	// IPv6Only pins the peer on the outer hop. It does not restrict the
	// final destination, DNS at the exit, or the local SOCKS control plane.
	IPv6Only bool
}

// ParseEndpoint parses host:port.
func ParseEndpoint(addr string) (Endpoint, error) {
	h, ps, err := net.SplitHostPort(addr)
	if err != nil {
		return Endpoint{}, invalid("endpoint %q must be host:port", addr)
	}
	port, err := strconv.Atoi(ps)
	if err != nil || port <= 0 || port > 65535 {
		return Endpoint{}, invalid("endpoint %q: bad port", addr)
	}
	return Endpoint{Host: h, Port: port}, nil
}

// ParseIPv6Endpoint requires one concrete [IPv6]:port. A DNS name would
// allow a resolver or dialer to try A records on failure. Keep the TLS
// identity separate in the selected transport profile.
func ParseIPv6Endpoint(raw string) (Endpoint, error) {
	addr, err := netip.ParseAddrPort(raw)
	if err != nil {
		return Endpoint{}, invalid("IPv6 only: expected [IPv6]:port / укажите [IPv6]:порт")
	}
	ep := Endpoint{Host: addr.Addr().String(), Port: int(addr.Port()), IPv6Only: true}
	if err = ep.validate(); err != nil {
		return Endpoint{}, err
	}
	return ep, nil
}

func (e Endpoint) validate() error {
	if e.IPv6Only {
		ip, err := netip.ParseAddr(e.Host)
		if err != nil || !ip.Is6() || ip.Is4In6() || ip.Zone() != "" || !(ip.IsGlobalUnicast() || ip.IsLoopback()) ||
			(!ip.IsLoopback() && netip.PrefixFrom(netip.IPv6Unspecified(), 96).Contains(ip)) {
			return invalid("IPv6 only: expected one IPv6 unicast address / нужен конкретный одноадресный IPv6 без зоны")
		}
	}

	if e.Host == "" {
		return invalid("endpoint host is required")
	}
	if e.Port <= 0 || e.Port > 65535 {
		return invalid("endpoint port %d out of range", e.Port)
	}
	return nil
}

func credFor(p *Profile, c Credential) (string, error) {
	switch p.Protocol {
	case ProtocolVLESS:
		if c.UUID == "" {
			return "", invalid("profile %s: vless credential uuid is required", p.ID)
		}
		return c.UUID, nil
	case ProtocolTrojan, ProtocolHysteria2, ProtocolAnyTLS:
		if c.Password == "" {
			return "", invalid("profile %s: %s credential password is required", p.ID, p.Protocol)
		}
		return c.Password, nil
	}
	return "", invalid("profile %s: unknown protocol", p.ID)
}

// tlsOutboundMap renders the client-side TLS object. Insecure is
// deliberately absent: ARA never disables verification
// (docs/TRANSPORTS.md — no weakened TLS on fallback, ever).
func (t *TLS) tlsOutboundMap() map[string]any {
	m := map[string]any{"enabled": true, "server_name": t.ServerName}
	if t.CAPath != "" {
		m["certificate_path"] = t.CAPath
	}
	if len(t.ALPN) > 0 {
		m["alpn"] = t.ALPN
	}
	return m
}

// A transit session can move from a 1500-byte route to a WireGuard path
// with an inner MTU as low as 1280 without changing its IP endpoints.
// A QUIC sender can then retain the larger path's packet size indefinitely:
// small canaries succeed while a TLS handshake stalls. Bound both senders
// from the first packet. 1200 bytes plus UDP and IPv6 headers fit in 1280.
func (p *Profile) renderTransitQUIC(m map[string]any) {
	if p.Role == RoleTransit && p.Protocol == ProtocolHysteria2 {
		m["initial_packet_size"] = 1200
		m["disable_path_mtu_discovery"] = true
	}
}

// RenderOutbound renders the sing-box outbound object for the hop
// (client side: the per-exit transit adapter or the client engine).
func RenderOutbound(p *Profile, e Endpoint, cred Credential, tag string) (map[string]any, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if err := CheckSupported(p.Role, p.Protocol, p.Security); err != nil {
		return nil, err
	}
	if err := e.validate(); err != nil {
		return nil, err
	}
	secret, err := credFor(p, cred)
	if err != nil {
		return nil, err
	}
	ob := map[string]any{
		"type": string(p.Protocol), "tag": tag,
		"server": e.Host, "server_port": e.Port,
		"tls": p.TLS.tlsOutboundMap(),
	}
	switch p.Protocol {
	case ProtocolVLESS:
		ob["uuid"] = secret
		// sing-box 1.14.9 defaults to XUDP if omitted. The Edge handles
		// native VLESS command 2 with single-destination datagrams.
		ob["packet_encoding"] = ""
	case ProtocolTrojan, ProtocolHysteria2, ProtocolAnyTLS:
		ob["password"] = secret
	}
	if p.Security == SecurityREALITY {
		p.renderRealityOutbound(ob)
	}
	p.renderTransitQUIC(ob)
	p.renderStream(ob)
	return ob, nil
}

// RenderInbound renders the sing-box inbound object for the server side
// of the hop (the exit engine terminating the protocol). certPath/keyPath
// is the server certificate issued by the hop CA.
func RenderInbound(p *Profile, e Endpoint, cred Credential, certPath, keyPath, tag string) (map[string]any, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if err := CheckSupported(p.Role, p.Protocol, p.Security); err != nil {
		return nil, err
	}
	if err := e.validate(); err != nil {
		return nil, err
	}
	if p.Security == SecurityTLS && (certPath == "" || keyPath == "") {
		return nil, invalid("profile %s: server certificate and key paths are required", p.ID)
	}
	secret, err := credFor(p, cred)
	if err != nil {
		return nil, err
	}
	var user map[string]any
	switch p.Protocol {
	case ProtocolVLESS:
		user = map[string]any{"uuid": secret}
	case ProtocolTrojan, ProtocolHysteria2, ProtocolAnyTLS:
		user = map[string]any{"password": secret}
		if p.Protocol == ProtocolAnyTLS {
			user["name"] = "transit"
		}
	}
	in := map[string]any{
		"type": string(p.Protocol), "tag": tag,
		"listen": e.Host, "listen_port": e.Port,
		"users": []map[string]any{user},
		"tls": map[string]any{
			"enabled":          true,
			"certificate_path": certPath,
			"key_path":         keyPath,
		},
	}
	if sni := p.TLS.ServerName; sni != "" {
		in["tls"].(map[string]any)["server_name"] = sni
	}
	if p.Security == SecurityREALITY {
		if certPath != "" || keyPath != "" {
			return nil, invalid("omit TLS files on REALITY / для REALITY уберите пути TLS")
		}
		tls, err := p.renderRealityInbound(e, cred, user)
		if err != nil {
			return nil, err
		}
		in["tls"] = tls
	}
	p.renderTransitQUIC(in)
	p.renderStream(in)
	return in, nil
}

// RenderExitServer renders the COMPLETE exit-side sing-box config for the
// hop: the protocol inbound terminating transit + a direct outbound. This
// is what `ara node transport render` writes for the exit host.
func RenderExitServer(p *Profile, e Endpoint, cred Credential, certPath, keyPath string) (map[string]any, error) {
	in, err := RenderInbound(p, e, cred, certPath, keyPath, "ti")
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"log":       map[string]any{"level": "warn"},
		"inbounds":  []map[string]any{in},
		"outbounds": []map[string]any{{"type": "direct"}},
	}, nil
}

// RenderExitAdapter renders the complete per-exit transit adapter config
// the edge host runs: SOCKS5 loopback inbound (ara-edge dials this,
// authenticated by the edge process boundary) → the profile's outbound.
// This is the ONLY supported way to add a transit protocol: ara-edge keeps
// every enforcement point (identity, policy, rate, quota, health) while
// sing-box owns the wire crypto (cmd/ara-edge main.go contract).
func RenderExitAdapter(p *Profile, e Endpoint, cred Credential, socksListen string, socksPort int) (map[string]any, error) {
	ob, err := RenderOutbound(p, e, cred, "exit-out")
	if err != nil {
		return nil, err
	}
	if socksPort <= 0 || socksPort > 65535 {
		return nil, invalid("socks port %d out of range", socksPort)
	}
	if !net.ParseIP(socksListen).IsLoopback() {
		return nil, invalid("SOCKS adapter requires a loopback IP / для адаптера SOCKS нужен адрес loopback")
	}
	return map[string]any{
		"log":       map[string]any{"level": "warn"},
		"inbounds":  []map[string]any{{"type": "socks", "tag": "exit-in", "listen": socksListen, "listen_port": socksPort}},
		"outbounds": []map[string]any{ob},
		"route":     map[string]any{"final": "exit-out"},
	}, nil
}

// Description is the stable one-line summary for status/audit (no secrets).
func (p *Profile) Description() string {
	if p.Stream != "" && p.Stream != "tcp" {
		return fmt.Sprintf("%s+%s/%s/%s", p.Protocol, p.Security, p.Stream, p.Transport)
	}
	return fmt.Sprintf("%s+%s/%s", p.Protocol, p.Security, p.Transport)
}
