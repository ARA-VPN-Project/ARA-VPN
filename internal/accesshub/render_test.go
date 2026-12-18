package accesshub

import (
	"bytes"
	"encoding/json"
	"testing"

	"aravpn/core/transportprofile"
	"github.com/google/uuid"
)

func gatewayTestConfig(t *testing.T) (Config, string) {
	t.Helper()
	secret, public, sid, err := transportprofile.NewRealityIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		ServerName: "edge.example", CertPath: "/example/cert.crt", KeyPath: "/example/key.pem",
		PrivateKey: secret, ShortID: sid, Hysteria2: true, AnyTLS: true, Reality: true,
		Listeners: []Listener{
			{IP: "127.0.0.1", Port: 12001, RealityPort: 13001, AnyTLSPort: 14001, UUIDs: []string{uuid.NewString(), uuid.NewString()}},
			{IP: "127.0.0.1", Port: 12002, RealityPort: 13002, AnyTLSPort: 14002},
		},
	}
	return cfg, public
}

func TestGatewayMapping(t *testing.T) {
	c, _ := gatewayTestConfig(t)
	first, second := c.Listeners[0].UUIDs[0], c.Listeners[0].UUIDs[1]
	c.Listeners[1].UUIDs = []string{first}
	data, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	var engine struct {
		Inbounds []struct {
			Tag, Type string
			Users     []struct{ Name, UUID, Password string }
		}
		Outbounds []struct {
			Tag, Type, UUID string
			Port            int     `json:"server_port"`
			Encoding        *string `json:"packet_encoding"`
			TLS             struct{ Enabled, Insecure bool }
		}
		Route struct {
			Rules []struct {
				Action, Outbound string
				Inbound          []string
				Auth             []string `json:"auth_user"`
			}
		}
	}
	if err = json.Unmarshal(data, &engine); err != nil {
		t.Fatal(err)
	}
	if len(engine.Inbounds) != 6 || len(engine.Outbounds) != 3 || len(engine.Route.Rules) != 4 || engine.Route.Rules[3].Action != "reject" {
		t.Fatal("missing users, protocols or reject guard")
	}
	if HysteriaPassword(first) == AnyTLSPassword(first) {
		t.Fatal("reused password between protocols")
	}
	for i, in := range engine.Inbounds {
		for _, user := range in.Users {
			found := false
			for _, rule := range engine.Route.Rules {
				if len(rule.Auth) != 1 || rule.Auth[0] != user.Name {
					continue
				}
				for _, tag := range rule.Inbound {
					if tag != in.Tag {
						continue
					}
					for _, out := range engine.Outbounds {
						if out.Tag != rule.Outbound {
							continue
						}
						if found || out.Type != "vless" || out.Port != c.Listeners[i/3].Port || !out.TLS.Enabled || out.TLS.Insecure || out.Encoding == nil || *out.Encoding != "" {
							t.Fatal("bad Edge return path")
						}
						if in.Type == "vless" && user.UUID != out.UUID || in.Type == "hysteria2" && user.Password != HysteriaPassword(out.UUID) || in.Type == "anytls" && user.Password != AnyTLSPassword(out.UUID) {
							t.Fatal("device changed in transit")
						}
						found = true
					}
				}
			}
			if !found {
				t.Fatal("unmapped credential")
			}
		}
	}
	c.Listeners[0].UUIDs = []string{second, first, first}
	again, err := Render(c)
	if err != nil || !bytes.Equal(data, again) {
		t.Fatal("unstable rendering after harmless reordering")
	}
	for i := range c.Listeners {
		c.Listeners[i].UUIDs = nil
	}
	data, err = Render(c)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(first)) || bytes.Contains(data, []byte(second)) || bytes.Contains(data, []byte("auth_user")) || !bytes.Contains(data, []byte("reserved-idle")) {
		t.Fatal("empty listener retained credentials or route")
	}
	again, err = Render(c)
	if err != nil || !bytes.Equal(data, again) {
		t.Fatal("inactive listeners cause a restart loop")
	}
}

func TestGatewayInvalid(t *testing.T) {
	for _, change := range []func(*Config){
		func(c *Config) { c.Listeners[0].IP = "::" },
		func(c *Config) { c.Listeners[0].RealityPort = c.Listeners[1].Port },
		func(c *Config) { c.Listeners[0].AnyTLSPort = c.Listeners[1].RealityPort },
		func(c *Config) { c.Listeners[0].UUIDs[0] = "malformed" },
		func(c *Config) { c.PrivateKey = "broken" },
		func(c *Config) { c.ShortID = "broken" },
		func(c *Config) { c.KeyPath = "" },
		func(c *Config) { c.CAPath = "../bad" },
	} {
		c, _ := gatewayTestConfig(t)
		change(&c)
		if raw, err := Render(c); err == nil || raw != nil {
			t.Fatal("accepted invalid gateway config")
		}
	}
}
