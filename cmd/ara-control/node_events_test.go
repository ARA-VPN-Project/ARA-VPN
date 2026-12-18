package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNodeEventTransitionsAndBound(t *testing.T) {
	s := ingressTestServer(t)
	const path = "/api/v1/node-events"
	ingressTestRequest(t, s, path, "GET", nil, 401)
	ingressTestRequest(t, s, path, "POST", nil, 405)
	now := time.Now().UTC()
	update := func(state, active string) {
		ingressTestWrite(t, s.edgeStatusPath, map[string]any{"generated_at": now, "nodes": []any{map[string]any{
			"id": "exit-1", "role": "foreign", "state": "healthy", "probe_at": now, "probe_ms": 13,
			"transit": map[string]any{"auto": true, "preferred": "a", "active": active, "adapters": []any{
				map[string]any{"profile_id": "a", "state": state, "probe_at": now, "last_error": "private message"},
				map[string]any{"profile_id": "b", "state": "healthy", "probe_at": now},
			}},
		}}})
		if err := s.pollNodeEvents(now); err != nil {
			t.Fatal(err)
		}
	}
	get := func() []nodeEvent {
		raw := ingressTestRequest(t, s, path, "GET", nil, 200)
		var h nodeHistory
		if json.Unmarshal(raw, &h) != nil || strings.Contains(string(raw), "private message") {
			t.Fatal("unsafe event response")
		}
		return h.Events
	}
	update("healthy", "a")
	update("healthy", "a")
	if len(get()) != 4 {
		t.Fatal("duplicate records")
	}
	update("down", "b")
	if ev := get()[0]; ev.Event != "failover" || ev.Profile != "b" {
		t.Fatal(ev)
	}
	update("healthy", "a")
	if ev := get()[0]; ev.Event != "recovery" || ev.Profile != "a" {
		t.Fatal(ev)
	}
	if err := s.pollNodeEvents(now.Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	stale := get()
	if stale[0].Event != "stale" {
		t.Fatal("stale not logged")
	}
	if err := s.pollNodeEvents(now.Add(21 * time.Second)); err != nil || len(get()) != len(stale) {
		t.Fatal("duplicate stale log")
	}
	h, err := s.loadNodeHistory()
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= nodeHistoryLimit+4; i++ {
		h.add(nodeEvent{Count: i})
	}
	if err = s.saveNodeHistory(h); err != nil {
		t.Fatal(err)
	}
	if got := get(); len(got) != nodeHistoryLimit || got[0].Count != nodeHistoryLimit+4 || got[len(got)-1].Count != 5 {
		t.Fatal("unbounded or unordered")
	}
	if info, err := os.Stat(filepath.Join(s.stateDir, "node-events.json")); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("insecure file")
	}
}

func TestNodeReportAuthenticationLimitsAndReplay(t *testing.T) {
	s := ingressTestServer(t)
	path := filepath.Join(s.stateDir, "report-keys")
	t.Setenv("ARA_EXIT_REPORT_KEYS", path)
	key := strings.Repeat("a", 64)
	ingressTestWrite(t, path, map[string]string{"exit-1": key, "other": strings.Repeat("b", 64)})
	at := time.Now().UTC().Add(-30 * time.Second)
	body := func(ts time.Time) string {
		return string(ingressTestJSON(t, map[string]any{"node": "exit-1", "at": ts, "state": "active", "errors": 3, "warnings": 4, "restarts": 2}))
	}
	good := body(at)
	send := func(scheme, secret, msg string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", scheme+"://control.example/api/v1/node-report", strings.NewReader(msg))
		r.Header.Set("Authorization", "Bearer "+secret)
		r.Header.Set("X-Forwarded-Proto", "https")
		w := httptest.NewRecorder()
		s.mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("got %d want %d", w.Code, want)
		}
	}
	send("http", key, good, 400)
	send("https", s.token, good, 401)
	send("https", strings.Repeat("b", 64), good, 401)
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	send("https", key, good, 401)
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{good + good, body(at.Add(-time.Hour)), body(at.Add(time.Hour)), strings.Replace(good, "active", "secret", 1), strings.Replace(good, `"errors":3`, `"errors":-1`, 1), strings.Replace(good, "{", `{"url":"private",`, 1), strings.Replace(good, "{", `{"node":"other",`, 1), good + strings.Repeat(" ", 1024)} {
		send("https", key, bad, 400)
	}
	send("https", key, good, 202)
	send("https", key, good, 429)
	send("https", key, body(at.Add(time.Second)), 429)
	h, err := s.loadNodeHistory()
	if err != nil || len(h.Events) != 3 {
		t.Fatal("incorrect aggregation", err)
	}
	last := h.Reports["exit-1"]
	last.Received = at
	h.Reports["exit-1"] = last
	if err := s.saveNodeHistory(h); err != nil {
		t.Fatal(err)
	}
	send("https", key, good, 429)
	send("https", key, strings.Replace(body(at.Add(time.Second)), `"restarts":2`, `"restarts":4`, 1), 202)
	if err = s.pollNodeEvents(time.Now().Add(2 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	raw := ingressTestRequest(t, s, "/api/v1/node-events", "GET", nil, 200)
	if json.Unmarshal(raw, &h) != nil || strings.Contains(string(raw), key) || h.Events[0].Event != "stale" || h.Events[1].Event != "restarts" || h.Events[1].Count != 2 {
		t.Fatal("replay, counter or privacy regression")
	}
	t.Setenv("ARA_EXIT_REPORT_KEYS", "")
	send("https", key, good, 404)
}
