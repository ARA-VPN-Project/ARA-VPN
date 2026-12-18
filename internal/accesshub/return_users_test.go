package accesshub

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/google/uuid"
)

func TestGatewayScopedUsers(t *testing.T) {
	cfg, _ := gatewayTestConfig(t)
	user := uuid.NewString()
	h, a, r := uuid.NewString(), uuid.NewString(), uuid.NewString()
	cfg.Listeners = cfg.Listeners[:1]
	ln := &cfg.Listeners[0]
	ln.UUIDs = nil
	ln.ReturnUsers = []ReturnUser{{user, "hysteria2", h}, {user, "anytls", a}}
	render := func() []byte {
		t.Helper()
		b, err := Render(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	raw := render()
	if bytes.Contains(raw, []byte(user)) {
		t.Fatal("unselected REALITY exposed the device UUID")
	}
	slices.Reverse(ln.ReturnUsers)
	if !bytes.Equal(raw, render()) {
		t.Fatal("harmless reorder would interrupt the gateway")
	}
	var parsed struct {
		Inbounds []struct {
			Tag, Type string
			Users     []struct{ Name, UUID, Password string }
		}
		Outbounds []struct{ Tag, UUID string }
		Route     struct {
			Rules []struct {
				Action, Outbound string
				In               []string `json:"inbound"`
				Auth             []string `json:"auth_user"`
			}
		}
	}
	if json.Unmarshal(raw, &parsed) != nil || len(parsed.Inbounds) != 3 || len(parsed.Outbounds) != 2 || len(parsed.Route.Rules) != 3 || parsed.Route.Rules[2].Action != "reject" {
		t.Fatal("invalid scoped gateway")
	}
	for _, in := range parsed.Inbounds {
		if len(in.Users) != 1 {
			t.Fatal("incorrect account count")
		}
		u := in.Users[0]
		wantKey, wantPassword := "", ""
		switch in.Type {
		case "hysteria2":
			wantKey, wantPassword = h, HysteriaPassword(user)
		case "anytls":
			wantKey, wantPassword = a, AnyTLSPassword(user)
		case "vless":
			if u.Name != "reserved-idle" || u.UUID == user {
				t.Fatal("prohibited REALITY login")
			}
		default:
			t.Fatal("unexpected protocol")
		}
		if u.Password != wantPassword {
			t.Fatal("external password changed")
		}
		var found []string
		for _, rule := range parsed.Route.Rules {
			if rule.Action != "route" || !slices.Contains(rule.Auth, u.Name) {
				continue
			}
			if !slices.Equal(rule.In, []string{in.Tag}) {
				t.Fatal("route crosses gateway protocols")
			}
			for _, out := range parsed.Outbounds {
				if rule.Outbound == out.Tag {
					found = append(found, out.UUID)
				}
			}
		}
		if wantKey == "" && len(found) > 0 || wantKey != "" && !slices.Equal(found, []string{wantKey}) {
			t.Fatal("missing or incorrect return credential")
		}
	}
	ln.ReturnUsers = append(ln.ReturnUsers, ReturnUser{user, "reality", r})
	if b := render(); !bytes.Contains(b, []byte(user)) || !bytes.Contains(b, []byte(r)) {
		t.Fatal("selected REALITY disappeared")
	}
	for _, bad := range []ReturnUser{{user, "ws", uuid.NewString()}, {user, "hysteria2", uuid.NewString()}, {uuid.NewString(), "anytls", r}, {uuid.NewString(), "reality", user}, {user, "", user}} {
		ln.ReturnUsers = append(ln.ReturnUsers[:3], bad)
		if b, err := Render(cfg); err == nil || b != nil {
			t.Fatal("ambiguous permissions accepted")
		}
	}
}
