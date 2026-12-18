package transportprofile

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRealityPeerValidation(t *testing.T) {
	private, pub, sid, err := NewRealityIdentity()
	if err != nil {
		t.Fatal(err)
	}
	p := trojanProfile()
	p.Security = SecurityREALITY
	p.Protocol = ProtocolVLESS
	p.TLS = &TLS{ServerName: "exit.example", RealityPublicKey: pub, RealityShortID: sid, RealityHandshakePort: 443}
	if err = p.Validate(); err != nil {
		t.Fatal(err)
	}
	cred := Credential{UUID: "fixture", RealityPrivateKey: private}
	body, _ := json.Marshal(cred)
	if string(body) != "{}" {
		t.Fatal("credential was serialized")
	}
	for _, edit := range []func(p *Profile){
		func(p *Profile) { p.TLS.ServerName = "localhost" },
		func(p *Profile) { p.TLS.ServerName = "exit.example/other" },
		func(p *Profile) { p.TLS.ServerName = "192.0.2.1" },
		func(p *Profile) { p.TLS.CAPath = "ca.crt" },
		func(p *Profile) { p.TLS.ALPN = []string{"http/1.1"} },
		func(p *Profile) { p.TLS.RealityHandshakePort = 0 },
		func(p *Profile) { p.TLS.RealityHandshakePort = 65536 },
		func(p *Profile) { p.TLS.RealityPublicKey = "invalid" },
		func(p *Profile) { p.TLS.RealityPublicKey = strings.Repeat("A", 43) },
		func(p *Profile) { p.TLS.RealityShortID = sid[:8] },
		func(p *Profile) { p.TLS.RealityShortID = strings.Repeat("g", 16) },
		func(p *Profile) { p.TLS.Flow = "unsupported" },
		func(p *Profile) { p.Stream = "ws" },
		func(p *Profile) { p.Stream = "grpc" },
		func(p *Profile) { p.Security = SecurityTLS },
		func(p *Profile) { p.Protocol = ProtocolTrojan },
	} {
		copyP := *p
		copyTLS := *p.TLS
		copyP.TLS = &copyTLS
		edit(&copyP)
		if copyP.Validate() == nil {
			t.Fatal("invalid combination accepted")
		}
	}
	for _, ep := range []Endpoint{{Host: "0.0.0.0", Port: 8443}, {Host: "192.0.2.1", Port: 443}, {Host: "arbitrary.example", Port: 8443}} {
		if _, err := RenderExitServer(p, ep, cred, "", ""); err == nil {
			t.Fatal("accepted ambiguous or recursive handshake")
		}
	}
	mismatch, _, _, err := NewRealityIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cred.RealityPrivateKey = mismatch
	ep := Endpoint{Host: "192.0.2.1", Port: 8443}
	if _, err := RenderExitServer(p, ep, cred, "", ""); err == nil {
		t.Fatal("mismatched key")
	}
	p.Role = RoleIngress
	p.TLS.RealityHandshakePort = 0
	ob, err := RenderOutbound(p, ep, cred, "client")
	if err != nil {
		t.Fatal(err)
	}
	tls := ob["tls"].(map[string]any)
	if ob["packet_encoding"] != "" || tls["reality"].(map[string]any)["public_key"] != pub || tls["utls"].(map[string]any)["fingerprint"] != "chrome" {
		t.Fatal("ingress Reality rendering")
	}
	p.TLS.Flow = FlowVision
	if p.Validate() == nil {
		t.Fatal("Vision accepted on ingress")
	}
}

func TestRealitySites(t *testing.T) {
	key, pub, sid, err := NewRealityIdentity()
	if err != nil {
		t.Fatal(err)
	}
	p := trojanProfile()
	p.Security = SecurityREALITY
	p.Protocol = ProtocolVLESS
	ep := Endpoint{Host: "192.0.2.10", Port: 443}
	for name, host := range map[string]string{"google": "www.google.com", "microsoft": "www.microsoft.com", "apple": "www.apple.com"} {
		p.TLS = &TLS{ServerName: host, RealitySite: name, RealityPublicKey: pub, RealityShortID: sid, RealityHandshakePort: 443}
		cred := Credential{UUID: "fixture", RealityPrivateKey: key}
		server, err := RenderExitServer(p, ep, cred, "", "")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(server)
		if !strings.Contains(string(b), `"handshake":{"server":"`+host+`","server_port":443}`) {
			t.Fatal("missing fixed handshake destination", name)
		}
		p.TLS.ServerName = "other.example"
		if p.Validate() == nil {
			t.Fatal("different SNI accepted")
		}
		p.TLS.ServerName = host
		p.TLS.RealityHandshakePort = 444
		if p.Validate() == nil {
			t.Fatal("arbitrary port accepted")
		}
	}
	for _, s := range []string{"random", "example.org", "127.0.0.1", "google:22"} {
		if _, err := RealitySite(s); err == nil {
			t.Fatal("unexpected target", s)
		}
	}
	for i := 0; i < 16; i++ {
		name, err := PickRealitySite()
		if err != nil {
			t.Fatal(err)
		}
		if host, err := RealitySite(name); err != nil || host == "" {
			t.Fatal("empty site")
		}
	}
}
