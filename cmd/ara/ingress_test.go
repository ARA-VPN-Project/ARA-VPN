package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aravpn/core/schema"
	"aravpn/internal/accesshub"
	"aravpn/internal/i18n"
)

// Exercise the actual authenticated client and redirect policy without
// opening any sockets or changing the machine's TLS trust store.
type ingressTransport func(*http.Request) *http.Response

func (rt ingressTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return rt(req), nil
}
func mockIngress(t *testing.T, rt ingressTransport) {
	t.Helper()
	t.Setenv("ARA_CONTROL_TOKEN", "fake-operator-token")
	t.Setenv("ARA_CONTROL_URL", "https://control.example/")
	prev := http.DefaultTransport
	http.DefaultTransport = rt
	t.Cleanup(func() { http.DefaultTransport = prev })
}
func ingressReply(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}
func ingressOutput(t *testing.T, lang i18n.Lang, jsonMode bool, want int, args ...string) string {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	prev := os.Stdout
	os.Stdout = file
	defer func() { os.Stdout = prev }()
	if rc := cmdIngress(&globals{json: jsonMode}, args, lang); rc != want {
		t.Fatalf("exit %d, want %d", rc, want)
	}
	b, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "fake-operator-token") {
		t.Fatal("exposed credential")
	}
	if jsonMode {
		var env schema.Envelope
		if json.Unmarshal(b, &env) != nil || env.APIVersion != schema.APIVersion || env.OK != (want == 0) || env.RequestID == "" || (want != 0 && (env.Error == nil || schema.ExitCodeFor(env.Error.Code) != want)) {
			t.Fatal("invalid envelope")
		}
	}
	return string(b)
}

func TestIngressPlanAndApply(t *testing.T) {
	file := filepath.Join(t.TempDir(), "plan.json")
	issued := ingressPlan{accesshub.Settings{Trojan: true, AnyTLS: true, Hysteria2: true, Reality: true, Base: 30555}, strings.Repeat("12", 32), time.Now().Unix() + 120}
	calls := 0
	mockIngress(t, func(r *http.Request) *http.Response {
		if r.Method != "POST" || r.URL.String() != "https://control.example"+ingressAPI || r.Header.Get("Authorization") != "Bearer fake-operator-token" {
			t.Fatal("invalid request")
		}
		var posted ingressPlan
		if json.NewDecoder(r.Body).Decode(&posted) != nil {
			t.Fatal("bad request body")
		}
		calls++
		switch calls {
		case 1:
			if posted != (ingressPlan{Settings: issued.Settings}) {
				t.Fatal("plan must only post the reviewed settings")
			}
			return ingressReply(200, string(mustJSON(issued)))
		case 2:
			if posted != issued {
				t.Fatal("changed the reviewed plan")
			}
			return ingressReply(202, `{"state":"pending"}`)
		case 3:
			if posted != issued {
				t.Fatal("resubmitted a different plan")
			}
			return ingressReply(409, "STALE_PLAN\n")
		default:
			t.Fatal("unexpected repeat call")
		}
		return nil
	})
	stdout := ingressOutput(t, i18n.EN, true, 0, "plan", "--protocols", "trojan,anytls,hysteria2,reality", "--base", "30555", "--output", file)
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("plan file permissions")
	}
	if p, ok := readIngressPlan(file); !ok || p != issued {
		t.Fatal("plan file mismatch")
	}
	if saveIngressPlan(file, ingressPlan{}) == nil {
		t.Fatal("overwrote a plan")
	}
	ingressOutput(t, i18n.EN, true, 4, "apply", "--plan-file", file, "--expected-hash", strings.Repeat("a", 64))
	ingressOutput(t, i18n.EN, true, 2, "apply", "--plan-file", file, "--expected-hash", "")
	ingressOutput(t, i18n.EN, true, 2, "apply", "--plan-file", file, "--plan-file", file)
	ingressOutput(t, i18n.EN, true, 2, "apply", "--plan-file", file, "--protocols", "none")
	if calls != 1 {
		t.Fatal("submitted unreviewed plan")
	}
	if !strings.Contains(ingressOutput(t, i18n.EN, true, 0, "apply", "--plan-file", file, "--expected-hash", issued.Hash), "pending") {
		t.Fatal("lost pending state")
	}
	if err := os.WriteFile(file, []byte(stdout), 0600); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ingressOutput(t, i18n.EN, true, 4, "apply", "--plan-file", file), schema.CodePlanStale) {
		t.Fatal("stale plan was not reported")
	}
	expired := issued
	expired.Expires = time.Now().Unix() - 1
	if err := os.WriteFile(file, mustJSON(expired), 0600); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ingressOutput(t, i18n.EN, true, 4, "apply", "--plan-file", file), schema.CodePlanExpired) {
		t.Fatal("expired plan")
	}
	if calls != 3 {
		t.Fatal("missing or repeated requests")
	}
}

func TestIngressGuardrails(t *testing.T) {
	for _, origin := range []string{"", "http://127.0.0.1:8080", "http://[::1]:8080", "https://control.example/prefix"} {
		if !ingressOriginOK(origin) {
			t.Error(origin)
		}
	}
	for _, origin := range []string{"http://control.example", "http://localhost", "http://127.0.0.1.example", "http://127.0.0.1@admin.example", "https://name@admin.example", "https://control.example/?param=1", "https://control.example#token", "file:///tmp/x"} {
		if ingressOriginOK(origin) {
			t.Error(origin)
		}
	}
	for _, name := range []string{"", "unknown", "trojan,", "none,anytls", "reality,reality"} {
		if _, ok := ingressSettings(name, 30443); ok {
			t.Errorf("accepted %q", name)
		}
	}
	if s, ok := ingressSettings("none", 30443); !ok || s != (accesshub.Settings{Base: 30443}) {
		t.Fatal("none")
	}
	calls := 0
	mockIngress(t, func(r *http.Request) *http.Response {
		calls++
		resp := ingressReply(307, "fake-operator-token")
		resp.Header.Set("Location", "http://control.example")
		return resp
	})
	ingressOutput(t, i18n.EN, true, 5, "status")
	t.Setenv("ARA_CONTROL_URL", "http://control.example")
	ingressOutput(t, i18n.EN, true, 2, "status")
	t.Setenv("ARA_CONTROL_URL", "")
	t.Setenv("ARA_CONTROL_TOKEN", "")
	ingressOutput(t, i18n.EN, true, 3, "exits")
	ingressOutput(t, i18n.EN, true, 2, "plan", "--base", "65535", "--protocols", "none")
	ingressOutput(t, i18n.EN, true, 2, "plan", "--token", "fake-operator-token")
	ingressOutput(t, i18n.EN, true, 2, "apply")
	if calls != 1 {
		t.Fatal("redirect followed, or unvalidated call")
	}
}

func TestIngressObservedStatus(t *testing.T) {
	mockIngress(t, func(r *http.Request) *http.Response {
		if r.Method != "GET" {
			t.Fatal("read-only command wrote")
		}
		switch r.URL.Path {
		case ingressAPI:
			return ingressReply(200, `{"state":"running","tls":[443],"trojan":true,"reality_ports":{"443":30443},"anytls_ports":{"443":30444},"hysteria_ports":{"443":true}}`)
		case "/api/v1/observed-exits":
			return ingressReply(200, `{"fresh":true,"nodes":[{"id":"test","state":"healthy","probe_ms":13,"transit":{"active":"primary","adapters":[{"profile_id":"backup","state":"stale","probe_ms":null}]}}]}`)
		}
		t.Fatal("wrong endpoint")
		return nil
	})
	human := ingressOutput(t, i18n.RU, false, 0, "status")
	for _, label := range []string{"Входы", "REALITY/TCP 30443", "AnyTLS/TCP 30444", "Hysteria2/UDP 443"} {
		if !strings.Contains(human, label) {
			t.Error(label)
		}
	}
	human = ingressOutput(t, i18n.EN, false, 0, "exits")
	for _, label := range []string{"Edge exits", "primary", "backup", "13.0 ms", "stale"} {
		if !strings.Contains(human, label) {
			t.Error(label)
		}
	}
	if !strings.Contains(ingressOutput(t, i18n.RU, true, 0, "exits"), `"probe_ms":null`) {
		t.Fatal("lost stale RTT")
	}
}
