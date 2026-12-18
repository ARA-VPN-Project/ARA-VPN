package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"aravpn/internal/controlstore"
	"aravpn/internal/service"
)

func TestPanelTransitAlternatives(t *testing.T) {
	dir := t.TempDir()
	svc, err := service.New(service.StateDir{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	st, err := svc.OpenControlStore()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err = st.AddNode("edge", "RU", "ru", 1); err != nil {
		t.Fatal(err)
	}
	if _, err = st.AddNode("exit", "NL", "foreign", 1); err != nil {
		t.Fatal(err)
	}
	audit, err := controlstore.OpenAudit(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := &server{svc: svc, store: st, stateDir: dir, audit: audit, edgeStatusPath: filepath.Join(dir, "status.json")}
	var ids []string
	for _, proto := range []string{"vless", "hysteria2", "trojan", "anytls"} {
		input := service.TransitProfileInput{NodeID: "exit", Protocol: proto, Security: "tls", GenerateSecret: true}
		input.TLS.ServerName = "exit.example"
		p, h, err := svc.TransitPlanAddProfile(input, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		result, err := svc.TransitApply(p.ID, h)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, result.Summary["profile"])
	}
	b, _ := json.Marshal(map[string]any{"edge_id": "edge", "exit_id": "exit", "profile_ids": ids[:2], "auto": true})
	w := httptest.NewRecorder()
	srv.handleLinks(w, httptest.NewRequest("POST", "/api/v1/links", bytes.NewReader(b)))
	var l controlstore.Link
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &l) != nil || !l.Auto || !slices.Equal(l.ProfileIDs, ids[:2]) {
		t.Fatalf("create failed %d", w.Code)
	}
	post := func(payload map[string]any, want int) {
		t.Helper()
		payload["link_id"] = l.ID
		body, _ := json.Marshal(payload)
		response := httptest.NewRecorder()
		srv.handleLinkSetProtocol(response, httptest.NewRequest("POST", "/api/v1/links/set-profile", bytes.NewReader(body)))
		if response.Code != want {
			t.Fatalf("got %d want %d", response.Code, want)
		}
	}
	post(map[string]any{"profile_ids": ids, "auto": true}, 200)
	if full, err := st.GetLink(l.ID); err != nil || !full.Auto || !slices.Equal(full.ProfileIDs, ids) {
		t.Fatal("did not persist all four options")
	}
	post(map[string]any{"profile_ids": ids[:2], "auto": true}, 200)
	pin := map[string]any{"profile_id": ids[1], "require_ready": true}
	post(pin, 409)
	observe := func(linkID, exit, state string, age time.Duration) {
		transit := map[string]any{"link_id": linkID, "approved_profile_ids": ids[:2], "adapters": []map[string]any{{"profile_id": ids[1], "state": state, "probe_at": time.Now().Add(-age)}}}
		data, _ := json.Marshal(map[string]any{"generated_at": time.Now(), "nodes": []map[string]any{{"id": exit, "probe_at": time.Now(), "transit": transit}}})
		if err := os.WriteFile(srv.edgeStatusPath, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	observe("another", "exit", "healthy", 0)
	post(pin, 409)
	observe(l.ID, "another", "healthy", 0)
	post(pin, 409)
	observe(l.ID, "exit", "down", 0)
	post(pin, 409)
	observe(l.ID, "exit", "healthy", time.Minute)
	post(pin, 409)
	observe(l.ID, "exit", "healthy", 0)
	post(map[string]any{"profile_ids": ids, "auto": true}, 409)
	post(map[string]any{"profile_ids": ids[:2], "socks_addr": "127.0.0.1:1024"}, 400)
	post(map[string]any{"profile_id": ids[0], "profile_ids": ids[:2]}, 400)
	post(map[string]any{"legacy": true}, 409)
	if actual, err := st.GetLink(l.ID); err != nil || !l.SameSelection(actual) {
		t.Fatal("failed requests changed order")
	}
	post(pin, 200)
	actual, err := st.GetLink(l.ID)
	if err != nil || actual.Auto || actual.Transport != "udp" || actual.ExitID != l.ExitID || !slices.Equal(actual.ProfileIDs, []string{ids[1], ids[0]}) {
		t.Fatal("manual pin", err)
	}
	post(map[string]any{"profile_ids": ids[:2], "auto": true}, 200)
	if actual, err := st.GetLink(l.ID); err != nil || !l.SameSelection(actual) {
		t.Fatal("auto not restored", err)
	}
}
