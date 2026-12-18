package transportprofile

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net"
	"regexp"
	"strings"
)

const FlowVision = "xtls-rprx-vision"

var dnsNamePart = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// NewRealityIdentity generates deployment material with the standard library.
// The private component must go straight to protected storage.
func NewRealityIdentity() (privateKey, publicKey, shortID string, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	var id [8]byte
	if _, err = rand.Read(id[:]); err != nil {
		return "", "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(key.Bytes()), base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), hex.EncodeToString(id[:]), nil
}

func (t *TLS) validateReality() error {
	if t == nil || len(t.ServerName) > 253 || net.ParseIP(t.ServerName) != nil || !strings.Contains(t.ServerName, ".") {
		return invalid("REALITY requires a DNS name / укажите DNS-имя для REALITY")
	}
	for _, part := range strings.Split(t.ServerName, ".") {
		if !dnsNamePart.MatchString(part) {
			return invalid("invalid REALITY SNI / некорректное имя SNI для REALITY")
		}
	}
	if t.CAPath != "" || len(t.ALPN) > 0 {
		return invalid("REALITY manages ALPN and trust / у REALITY собственные настройки ALPN и доверия")
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(t.RealityPublicKey)
	if err != nil || len(key) != 32 || len(t.RealityPublicKey) != 43 || string(key) == string(make([]byte, 32)) {
		return invalid("invalid REALITY public key / неверный открытый ключ REALITY")
	}
	if _, err := hex.DecodeString(t.RealityShortID); len(t.RealityShortID) != 16 || err != nil {
		return invalid("expected 16 hex digits for short ID / short ID должен содержать 16 шестнадцатеричных цифр")
	}
	return nil
}

// ValidateRealityClient is specific to the ARA client-facing REALITY hop.
func (t *TLS) ValidateRealityClient() error {
	if err := t.validateReality(); err != nil {
		return err
	}
	if t.Flow != "" || t.RealitySite != "" || t.RealityHandshakePort != 0 {
		return invalid("transit options on ingress / параметры транзита на клиентском входе")
	}
	return nil
}

func (p *Profile) validateRealityProfile() error {
	if p.Protocol != ProtocolVLESS || p.Transport != TransportTCP || p.Stream != "" && p.Stream != "tcp" {
		return &UnsupportedError{What: "REALITY requires VLESS/TCP / REALITY требует VLESS/TCP"}
	}
	if p.Role == RoleIngress {
		return p.TLS.ValidateRealityClient()
	}
	if err := p.TLS.validateReality(); err != nil {
		return err
	}
	host, err := RealitySite(p.TLS.RealitySite)
	if err != nil {
		return err
	}
	if host != "" && (p.TLS.ServerName != host || p.TLS.RealityHandshakePort != 443) {
		return invalid("имя и порт не соответствуют сайту REALITY / REALITY site requires its exact SNI and port 443")
	}
	if p.TLS.RealityHandshakePort <= 0 || p.TLS.RealityHandshakePort > 65535 {
		return invalid("specify your TLS handshake port / укажите порт своего TLS-сервера")
	}
	if p.TLS.Flow != "" && p.TLS.Flow != FlowVision {
		return &UnsupportedError{What: "unknown REALITY flow / неизвестный режим REALITY"}
	}
	return nil
}

// VerifyRealityKey checks the binding before plan application and rendering.
func (t *TLS) VerifyRealityKey(encoded string) error {
	data, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err == nil && len(encoded) == 43 {
		private, err := ecdh.X25519().NewPrivateKey(data)
		if err == nil && base64.RawURLEncoding.EncodeToString(private.PublicKey().Bytes()) == t.RealityPublicKey {
			return nil
		}
	}
	return invalid("REALITY key mismatch / ключи REALITY не совпадают")
}

func (p *Profile) renderRealityInbound(e Endpoint, cred Credential, user map[string]any) (map[string]any, error) {
	if p.Role != RoleTransit {
		return nil, &UnsupportedError{What: "use the dedicated ingress / выберите отдельный клиентский вход"}
	}
	if err := p.TLS.VerifyRealityKey(cred.RealityPrivateKey); err != nil {
		return nil, err
	}
	// Own TLS remains the default. External presets have fixed destinations.
	site, err := RealitySite(p.TLS.RealitySite)
	if err != nil {
		return nil, err
	}
	addr := net.ParseIP(e.Host)
	if addr == nil || addr.IsUnspecified() || addr.IsMulticast() || site == "" && e.Port == p.TLS.RealityHandshakePort {
		return nil, invalid("use the exit IP and a distinct local TLS port / укажите IP выхода и отдельный порт TLS")
	}
	if site == "" {
		site = e.Host
	}
	if p.TLS.Flow != "" {
		user["flow"] = p.TLS.Flow
	}
	return map[string]any{
		"enabled": true, "server_name": p.TLS.ServerName,
		"reality": map[string]any{
			"enabled":     true,
			"handshake":   map[string]any{"server": site, "server_port": p.TLS.RealityHandshakePort},
			"private_key": cred.RealityPrivateKey,
			"short_id":    []string{p.TLS.RealityShortID},
		},
	}, nil
}

func (p *Profile) renderRealityOutbound(ob map[string]any) {
	tls := ob["tls"].(map[string]any)
	tls["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
	tls["reality"] = map[string]any{"enabled": true, "public_key": p.TLS.RealityPublicKey, "short_id": p.TLS.RealityShortID}
	if p.TLS.Flow == FlowVision {
		ob["flow"] = FlowVision
		// Only sing-box to sing-box. Vision rejects native VLESS command 2.
		ob["packet_encoding"] = "xudp"
	}
}
