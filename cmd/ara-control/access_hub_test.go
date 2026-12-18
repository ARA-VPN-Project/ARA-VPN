package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aravpn/internal/accesshub"
	"aravpn/internal/controlstore"
)

const ingressTestPath = "/api/v1/client-transports"
const observedTestPath = "/api/v1/observed-exits"

func ingressTestServer(t *testing.T) *server {
	t.Helper()
	t.Setenv("ARA_LOCAL_SUB_EDGE", "edge")
	t.Setenv("ARA_LOCAL_TROJAN", "")
	dir := t.TempDir()
	audit, err := controlstore.OpenAudit(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := &server{adminPath: "/operator", stateDir: dir, edgeStatusPath: filepath.Join(dir, "edge.json"), mux: http.NewServeMux(), token: "test-token", audit: audit}
	s.routes()
	return s
}

func ingressTestJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func ingressTestWrite(t *testing.T, path string, v any) {
	t.Helper()
	if err := os.WriteFile(path, ingressTestJSON(t, v), 0600); err != nil {
		t.Fatal(err)
	}
}

func ingressTestRequest(t *testing.T, s *server, path, method string, body []byte, want int) []byte {
	t.Helper()
	req := httptest.NewRequest(method, "https://panel.example"+path, bytes.NewReader(body))
	if want != 401 {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, req)
	if w.Code != want {
		t.Fatalf("%s %s: got %d want %d", method, path, w.Code, want)
	}
	if want != 401 && w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("cacheable management endpoint")
	}
	return w.Body.Bytes()
}

func TestObservedExitsFreshnessAndSafeStatus(t *testing.T) {
	s := ingressTestServer(t)
	ingressTestRequest(t, s, observedTestPath, "GET", nil, 401)
	ingressTestRequest(t, s, observedTestPath, "POST", nil, 405)
	fetch := func() []byte { return ingressTestRequest(t, s, observedTestPath, "GET", nil, 200) }
	offline := func() {
		t.Helper()
		if got := strings.TrimSpace(string(fetch())); got != `{"fresh":false}` {
			t.Fatalf("expected no usable snapshot, got %q", got)
		}
	}
	offline()
	now := time.Now().UTC()
	old := now.Add(-30 * time.Second)
	state := map[string]any{
		"generated_at": now, "instance": "private-instance", "tls_cert_path": "/private-cert",
		"route_ports":         map[string]int{"private-binding": 33333},
		"local_subscriptions": map[string]any{"private-account": true},
		"nodes": []any{
			map[string]any{
				"id": "exit-a", "role": "foreign", "country": "NL", "state": "healthy", "probe_at": now, "probe_ms": 13.5, "last_error": "private-diagnostics",
				"transit": map[string]any{
					"link_id": "lnk-a", "preferred": "a", "active": "b", "approved_profile_ids": []string{"a", "b"}, "auto": true, "reason": "failover",
					"adapters": []any{
						map[string]any{"profile_id": "a", "state": "down", "probe_at": now, "last_error": "timeout", "socks_addr": "private-socket"},
						map[string]any{"profile_id": "b", "state": "healthy", "probe_at": now, "probe_ms": 13.5, "credential": "private-credential"},
					},
				},
			},
			map[string]any{
				"id": "exit-b", "state": "healthy", "probe_at": old, "probe_ms": 22,
				"transit": map[string]any{
					"active": "c", "reason": "primary", "adapters": []any{map[string]any{"profile_id": "c", "state": "healthy", "probe_at": old, "probe_ms": 22}},
				},
			},
			map[string]any{"id": "exit-c", "state": "healthy", "probe_at": now.Add(time.Minute), "probe_ms": 1},
		},
	}
	ingressTestWrite(t, s.edgeStatusPath, state)
	data := fetch()
	if bytes.Contains(data, []byte("private-")) {
		t.Fatal("snapshot leaked control state")
	}
	var view struct {
		Fresh bool
		At    time.Time
		Nodes []struct {
			State   string
			RTT     *float64 `json:"probe_ms"`
			Transit *transportObservation
		}
	}
	if json.Unmarshal(data, &view) != nil || !view.Fresh || !view.At.Equal(now) || len(view.Nodes) != 3 {
		t.Fatal("current snapshot missing")
	}
	n := view.Nodes[0]
	tr := n.Transit
	if n.State != "healthy" || n.RTT == nil || *n.RTT != 13.5 || tr == nil || tr.Link != "lnk-a" || !tr.Auto || tr.Preferred != "a" || tr.Active != "b" || tr.Reason != "failover" || len(tr.Approved) != 2 || len(tr.Adapters) != 2 || tr.Adapters[0].Error != "timeout" || tr.Adapters[1].RTT == nil {
		t.Fatal("effective path or adapter health missing")
	}
	for _, n := range view.Nodes[1:] {
		if n.State != "stale" || n.RTT != nil {
			t.Fatal("stale or future sample looked healthy")
		}
	}
	tr = view.Nodes[1].Transit
	if tr == nil || tr.Active != "" || tr.Reason != "stale" || len(tr.Adapters) != 1 || tr.Adapters[0].State != "stale" || tr.Adapters[0].RTT != nil {
		t.Fatal("stale path shown as active")
	}
	for _, at := range []time.Time{now.Add(-12 * time.Second), now.Add(time.Minute), {}} {
		state["generated_at"] = at
		ingressTestWrite(t, s.edgeStatusPath, state)
		offline()
	}
	if err := os.WriteFile(s.edgeStatusPath, []byte("invalid-status"), 0600); err != nil {
		t.Fatal(err)
	}
	offline()
	state["generated_at"] = now
	state["ignored"] = strings.Repeat("x", 257<<10)
	ingressTestWrite(t, s.edgeStatusPath, state)
	offline()
}

func TestClientTransportsFreshnessAndValidation(t *testing.T) {
	s := ingressTestServer(t)
	request := func(method string, body string, want int) []byte {
		t.Helper()
		return ingressTestRequest(t, s, ingressTestPath, method, []byte(body), want)
	}
	const plan = `{"settings":{"base":30443,"reality":true}}`
	request("GET", "", 401)
	request("POST", plan, 401)
	request("DELETE", "", 405)
	now := time.Now().UTC()
	path := filepath.Join(s.stateDir, accesshub.StatusFile)
	data := map[string]any{
		"state": "running", "at": now, "trojan": true, "tls": []int{29443}, "hysteria_ports": map[int]bool{29443: true}, "anytls_ports": map[int]int{29443: 30444},
		"private_key": "private-identity", "credentials": []string{"private-password"},
	}
	offline := func() {
		t.Helper()
		var st accesshub.Status
		if json.Unmarshal(request("GET", "", 200), &st) != nil || st.State != "offline" || st.Trojan || len(st.Hysteria) > 0 || len(st.AnyTLS) > 0 {
			t.Fatal("inactive gateway advertised")
		}
		if s.trojanReady() || s.hysteriaReady(29443) || s.anyTLSPort(29443) != 0 {
			t.Fatal("stale export readiness")
		}
		if got := strings.TrimSpace(string(request("POST", plan, 409))); got != "EDGE_OFFLINE" {
			t.Fatal("expected readiness error")
		}
	}
	offline()
	for _, at := range []time.Time{now.Add(-16 * time.Second), now.Add(time.Minute)} {
		data["at"] = at
		ingressTestWrite(t, path, data)
		offline()
	}
	data["at"], data["state"] = now, "offline"
	ingressTestWrite(t, path, data)
	offline()
	data["state"] = "running"
	ingressTestWrite(t, path, data)
	t.Setenv("ARA_LOCAL_SUB_EDGE", "")
	offline()
	t.Setenv("ARA_LOCAL_SUB_EDGE", "edge")
	resp := request("GET", "", 200)
	if bytes.Contains(resp, []byte("private-")) || !s.trojanReady() || !s.hysteriaReady(29443) || s.anyTLSPort(29443) != 30444 {
		t.Fatal("unexpected capabilities or sensitive fields")
	}
	for _, bad := range []string{"", `{}`, `{"settings":{"base":1023}}`, `{"settings":{"base":65401}}`, `{"settings":{"base":30443,"listen":"0.0.0.0"}}`, plan + `{}`, plan + strings.Repeat(" ", 2049)} {
		request("POST", bad, 400)
	}
	if _, err := os.Stat(filepath.Join(s.stateDir, accesshub.DesiredFile)); !os.IsNotExist(err) {
		t.Fatal("invalid request wrote state")
	}
}

func TestClientTransportsConfirmationAndRollback(t *testing.T) {
	s := ingressTestServer(t)
	file := filepath.Join(s.stateDir, accesshub.DesiredFile)
	status := filepath.Join(s.stateDir, accesshub.StatusFile)
	before := accesshub.Settings{Base: 30443, Trojan: true}
	desired := accesshub.Settings{Base: 30443, AnyTLS: true, Hysteria2: true, Reality: true, Trojan: true}
	st := accesshub.Status{At: time.Now(), State: "idle", Current: before, TLS: []int{29443, 29444}}
	ingressTestWrite(t, status, st)
	ingressTestWrite(t, file, before)
	post := func(in ingressRequest, want int) []byte {
		t.Helper()
		return ingressTestRequest(t, s, ingressTestPath, "POST", ingressTestJSON(t, in), want)
	}
	plan := func() ingressRequest {
		t.Helper()
		var p ingressRequest
		now := time.Now().Unix()
		if json.Unmarshal(post(ingressRequest{Settings: desired}, 200), &p) != nil || p.Settings != desired || p.Expires <= now || p.Expires > time.Now().Unix()+120 {
			t.Fatal("invalid plan")
		}
		if b, err := hex.DecodeString(p.Hash); err != nil || len(b) != 32 {
			t.Fatal("missing confirmation digest")
		}
		return p
	}
	check := func(path string, value accesshub.Settings) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(data, ingressTestJSON(t, value)) {
			t.Fatal("unexpected saved settings")
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("unprotected transport state")
		}
	}
	p := plan()
	reject := func(q ingressRequest) {
		t.Helper()
		if got := strings.TrimSpace(string(post(q, 409))); got != "STALE_PLAN" {
			t.Fatal("wrong rejection reason")
		}
	}
	bad := p
	bad.Settings.AnyTLS = false
	reject(bad)
	bad = p
	bad.Expires = time.Now().Unix() - 1
	reject(bad)
	bad = p
	bad.Hash = strings.Repeat("0", 64)
	reject(bad)
	t.Setenv("ARA_LOCAL_SUB_EDGE", "other")
	reject(p)
	t.Setenv("ARA_LOCAL_SUB_EDGE", "edge")
	changed := st
	changed.TLS = []int{29443}
	ingressTestWrite(t, status, changed)
	reject(p)
	changed = st
	changed.Current.Trojan = false
	ingressTestWrite(t, status, changed)
	reject(p)
	st.At = time.Now()
	ingressTestWrite(t, status, st)
	check(file, before)
	ingressTestWrite(t, file, accesshub.Settings{Base: 31443})
	reject(p)
	check(file, accesshub.Settings{Base: 31443})
	if _, err := os.Stat(file + ".previous"); !os.IsNotExist(err) {
		t.Fatal("backup taken before confirmation")
	}
	ingressTestWrite(t, file, before)
	if got := strings.TrimSpace(string(post(p, 202))); got != `{"state":"pending"}` {
		t.Fatal("apply must not claim serving readiness")
	}
	check(file, desired)
	check(file+".previous", before)
	reject(p)
	entries, err := s.audit.Tail(10)
	if err != nil || len(entries) != 1 || entries[0].Result != "pending" || entries[0].ObjectID != p.Hash || entries[0].Action != "access.transport.request" {
		t.Fatal("missing pending audit record")
	}
	post(plan(), 202)
	check(file+".previous", before)
}

func TestClientTransportsNoSymlinkBackup(t *testing.T) {
	s := ingressTestServer(t)
	path := filepath.Join(s.stateDir, accesshub.DesiredFile)
	ingressTestWrite(t, filepath.Join(s.stateDir, accesshub.StatusFile), accesshub.Status{At: time.Now(), State: "idle", TLS: []int{29443}})
	other := filepath.Join(s.stateDir, "untouched.json")
	ingressTestWrite(t, other, accesshub.Settings{Base: 30443})
	if err := os.Symlink(other, path); err != nil {
		t.Fatal(err)
	}
	ingressTestRequest(t, s, ingressTestPath, "POST", []byte(`{"settings":{"base":30443}}`), 500)
	if _, err := os.Stat(path + ".previous"); !os.IsNotExist(err) {
		t.Fatal("symlink copied")
	}
}
