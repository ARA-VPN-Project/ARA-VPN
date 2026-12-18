package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"aravpn/core/policy"
	"aravpn/core/schema"
)

func catalogOutput(t *testing.T, ok bool, args ...string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	prev := os.Stdout
	os.Stdout = f
	defer func() { os.Stdout = prev }()
	code := run(append(args, "--json"))
	data, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	var env schema.Envelope
	if json.Unmarshal(data, &env) != nil || env.OK != ok || (code == 0) != ok || strings.Contains(string(data), "fake-operator-token") {
		t.Fatalf("invalid result %d", code)
	}
	return string(data)
}

func TestPresetCLIPlansWithoutPublishing(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "candidate.json")
	catalog := `{"presets":[{"id":"chat","pack":"mainstream maximum ai-full","action":"FOREIGN_POOL"},{"id":"restricted","pack":"maximum adult","action":"FOREIGN_POOL"},{"id":"local","pack":"local","action":"DIRECT"}]}`
	active := policy.Policy{SchemaVersion: 1, Revision: 7, Rules: []policy.Rule{{ID: "manual", Enabled: false, Action: policy.ActionBlock, DomainExact: []string{"example.org"}}}}
	posts := 0
	mockIngress(t, func(r *http.Request) *http.Response {
		if r.Header.Get("Authorization") != "Bearer fake-operator-token" {
			t.Fatal("missing credential")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET " + presetEndpoint:
			return ingressReply(200, catalog)
		case "GET /api/v1/policy":
			return ingressReply(200, string(mustJSON(active)))
		case "POST " + presetEndpoint:
			posts++
			var req struct {
				Selected  []string
				Candidate policy.Policy
			}
			if json.NewDecoder(r.Body).Decode(&req) != nil || !slices.Equal(req.Selected, []string{"chat"}) || !validPolicyExtension(active, req.Candidate) {
				t.Fatal("changed the operator selection")
			}
			req.Candidate.Rules = append(req.Candidate.Rules, policy.Rule{ID: "preset-chat-suffix", Enabled: true, DomainSuffix: []string{"example.net"}, Action: policy.ActionForeignPool})
			if posts > 1 {
				req.Candidate.Rules[0].Enabled = true
			}
			return ingressReply(200, string(mustJSON(map[string]any{"candidate": req.Candidate, "added": []string{"chat"}})))
		default:
			t.Fatal("unexpected action")
		}
		return nil
	})
	if out := catalogOutput(t, true, "presets", "list", "--pack", "maximum"); !strings.Contains(out, "restricted") || strings.Contains(out, "local") {
		t.Fatal("pack filter")
	}
	catalogOutput(t, false, "presets", "draft", "--pack", "unknown", "--output", dst)
	catalogOutput(t, false, "presets", "draft", "--pack", "mainstream,unknown", "--output", dst)
	out := catalogOutput(t, true, "policy", "presets", "draft", "--pack", "mainstream", "--ids", "chat", "--output", dst)
	if !strings.Contains(out, `"published":false`) {
		t.Fatal("missing draft marker")
	}
	b, err := os.ReadFile(dst)
	var p policy.Policy
	if err != nil || json.Unmarshal(b, &p) != nil || !validPolicyExtension(active, p) || len(p.Rules) != 2 {
		t.Fatal("invalid draft")
	}
	if info, err := os.Stat(dst); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("insecure file")
	}
	catalogOutput(t, false, "presets", "plan", "--pack", "mainstream", "--output", dst)
	if posts != 1 {
		t.Fatal("overwrote draft")
	}
	catalogOutput(t, false, "presets", "draft", "--ids", "chat", "--output", dst+".unsafe")
	if _, err := os.Stat(dst + ".unsafe"); !os.IsNotExist(err) {
		t.Fatal("accepted changed manual rule")
	}
}

func TestNodeEventsCLI(t *testing.T) {
	calls := 0
	mockIngress(t, func(r *http.Request) *http.Response {
		calls++
		if r.Method != "GET" || r.URL.Path != "/api/v1/node-events" || r.Header.Get("Authorization") != "Bearer fake-operator-token" {
			t.Fatal("wrong request")
		}
		return ingressReply(200, `{"events":[{"at":"2026-01-01T10:00:00Z","node":"nl","source":"adapter","event":"state","state":"down"},{"at":"2026-01-01T10:01:00Z","node":"nl","source":"adapter","event":"recovery","state":"healthy","probe_ms":6.2},{"at":"2026-01-01T10:02:00Z","node":"other","source":"report","event":"errors","count":1}]}`)
	})
	out := catalogOutput(t, true, "node", "events", "--node", "nl", "--source", "adapter", "--limit", "1")
	if !strings.Contains(out, "recovery") || strings.Contains(out, "down") || strings.Contains(out, "other") {
		t.Fatal("incorrect event filter")
	}
	catalogOutput(t, false, "node-events", "--limit", "0")
	t.Setenv("ARA_CONTROL_URL", "http://control.example")
	catalogOutput(t, false, "node-events")
	catalogOutput(t, false, "presets", "list")
	if calls != 1 {
		t.Fatal("unsafe or malformed request")
	}
}

func TestNodeEventsPanelSharing(t *testing.T) {
	calls := 0
	mockIngress(t, func(r *http.Request) *http.Response {
		calls++
		if r.Header.Get("Authorization") != "Bearer fake-operator-token" || r.URL.Host != "control.example" {
			t.Fatal("wrong control origin or authentication")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/panel/event-links":
			return ingressReply(200, `{"links":[{"peer":"other","share":false,"receive":false,"origin":"","secret":"never-print"}]}`)
		case "POST /api/v1/panel/event-links":
			var p map[string]any
			if json.NewDecoder(r.Body).Decode(&p) != nil || len(p) != 4 || p["peer"] != "other" || p["share"] != false || p["receive"] != true || p["origin"] != "https://other.example" {
				t.Fatal("changed permissions")
			}
			return ingressReply(200, `{"links":[{"peer":"other","share":false,"receive":true,"origin":"https://other.example"}]}`)
		case "GET /api/v1/panel/events":
			if len(r.URL.Query()) != 1 {
				t.Fatal("query injection")
			}
			return ingressReply(200, `{"peer":"other","recipient":"local","at":1800000000,"events":[{"at":"2026-01-02T10:00:00Z","node":"nl","source":"edge","event":"failover","state":"healthy","secret":"never-print"}]}`)
		default:
			t.Fatal("unexpected action")
		}
		return nil
	})
	out := catalogOutput(t, true, "node-events", "links")
	if strings.Contains(out, "never-print") || !strings.Contains(out, `"receive":false`) {
		t.Fatal("wrong default permissions")
	}
	for _, origin := range []string{"http://127.0.0.1", "https://user:pass@example.org", "https://example.org/a", "https://example.org?x", "https://example.org#fragment", "https://example.org:70000", ""} {
		catalogOutput(t, false, "node-events", "set-link", "--peer", "other", "--share", "false", "--receive", "true", "--origin", origin)
	}
	catalogOutput(t, false, "node-events", "set-link", "--peer", "other", "--share", "true")
	catalogOutput(t, false, "node-events", "set-link", "--peer", "other", "--share", "false", "--receive", "true")
	catalogOutput(t, false, "node-events", "set-link", "--peer", "other", "--share", "true", "--receive", "false", "--origin", "https://other.example")
	if calls != 1 {
		t.Fatal("invalid changes reached server")
	}
	catalogOutput(t, true, "node-events", "set-link", "--peer", "other", "--share", "false", "--receive", "true", "--origin", "https://other.example/")
	out = catalogOutput(t, true, "node-events", "--peer", "other")
	if !strings.Contains(out, "failover") || !strings.Contains(out, `"recipient":"local"`) || strings.Contains(out, "never-print") {
		t.Fatal("invalid snapshot")
	}
	catalogOutput(t, false, "node-events", "--peer", "another&peer=other")
	if calls != 4 {
		t.Fatal("unexpected network activity")
	}
}
