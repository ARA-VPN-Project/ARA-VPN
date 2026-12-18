package main

import (
	"bytes"
	"encoding/json"
	"github.com/google/uuid"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"aravpn/internal/controlstore"
	"aravpn/internal/service"
)

func TestPanelTransitStreamRoundtrip(t *testing.T) {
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
	if _, err = st.AddNode("exit", "NL", "foreign", 1); err != nil {
		t.Fatal(err)
	}
	audit, err := controlstore.OpenAudit(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := &server{svc: svc, store: st, stateDir: dir, audit: audit}
	const uri = "/api/v1/transit-profiles"
	body := `{"node_id":"exit","protocol":"trojan","server_name":"exit.example","secret":"test-value","stream":"ws","ws_path":"/ws/test"}`
	req := func(method, b string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		srv.handleTransitProfiles(w, httptest.NewRequest(method, uri, strings.NewReader(b)))
		if strings.Contains(w.Body.String(), "test-value") {
			t.Fatal("credential leaked")
		}
		return w
	}
	if w := req("POST", body); w.Code != http.StatusCreated {
		t.Fatalf("post status %d", w.Code)
	}
	if w := req("POST", strings.Replace(body, "/ws/test", "/../foo", 1)); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid path status %d", w.Code)
	}
	w := req("GET", "")
	var r struct {
		Profiles []controlstore.TransportProfile
	}
	if err = json.Unmarshal(w.Body.Bytes(), &r); err != nil || len(r.Profiles) != 1 || r.Profiles[0].Stream != "ws" || r.Profiles[0].WSPath != "/ws/test" {
		t.Fatal("profile mismatch", err)
	}
}

func TestPanelTransitReality(t *testing.T) {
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
	if _, err = st.AddNode("exit", "NL", "foreign", 1); err != nil {
		t.Fatal(err)
	}
	audit, err := controlstore.OpenAudit(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := &server{svc: svc, store: st, stateDir: dir, audit: audit}
	credential := uuid.NewString()
	payload := map[string]any{"protocol": "vless", "security": "reality", "server_name": "exit.example", "node_id": "exit", "secret": credential, "stream": "tcp", "flow": "xtls-rprx-vision", "reality_handshake_port": 443}
	post := func() *httptest.ResponseRecorder {
		b, _ := json.Marshal(payload)
		w := httptest.NewRecorder()
		srv.handleTransitProfiles(w, httptest.NewRequest("POST", "/api/v1/transit-profiles", bytes.NewReader(b)))
		return w
	}
	if w := post(); w.Code != 201 || strings.Contains(w.Body.String(), credential) || strings.Contains(w.Body.String(), "private_key") || !strings.Contains(w.Body.String(), "reality_public_key") {
		t.Fatalf("invalid response, status %d", w.Code)
	}
	payload["reality_site"] = "microsoft"
	if w := post(); w.Code == 201 {
		t.Fatal("accepted conflicting name")
	}
	payload["server_name"] = "www.microsoft.com"
	if w := post(); w.Code != 201 || !strings.Contains(w.Body.String(), `"reality_site":"microsoft"`) {
		t.Fatalf("site not persisted %d", w.Code)
	}
	payload["private_key"] = "injected"
	if w := post(); w.Code != 400 {
		t.Fatalf("accepted private key, status %d", w.Code)
	}
}

func TestPanelTransitGeneratedCredentials(t *testing.T) {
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
	if _, err = st.AddNode("exit", "NL", "foreign", 1); err != nil {
		t.Fatal(err)
	}
	audit, err := controlstore.OpenAudit(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := &server{svc: svc, store: st, stateDir: dir, audit: audit}
	for _, proto := range []string{"vless", "trojan", "hysteria2", "anytls"} {
		body := map[string]any{"node_id": "exit", "protocol": proto, "server_name": "exit.example", "generate_secret": true}
		if proto == "vless" {
			body["security"] = "reality"
			body["reality_handshake_port"] = 443
		}
		for _, manual := range []bool{false, true} {
			if manual {
				body["secret"] = "conflicting"
			}
			b, _ := json.Marshal(body)
			w := httptest.NewRecorder()
			srv.handleTransitProfiles(w, httptest.NewRequest("POST", "/api/v1/transit-profiles", bytes.NewReader(b)))
			if manual {
				if w.Code != 400 {
					t.Fatalf("%s accepted two credential sources", proto)
				}
				continue
			}
			if w.Code != http.StatusCreated {
				t.Fatalf("%s status %d", proto, w.Code)
			}
			profiles, err := st.ListTransportProfiles("exit")
			if err != nil || len(profiles) == 0 {
				t.Fatal("missing profile", err)
			}
			latest := profiles[len(profiles)-1]
			if string(latest.Protocol) != proto {
				t.Fatal("profile ordering")
			}
			credential, err := st.TransitSecret(latest.ID)
			if err != nil || len(credential) < 24 || strings.Contains(w.Body.String(), credential) {
				t.Fatal("missing or exposed generated credential", err)
			}
			if proto == "vless" {
				if _, err = uuid.Parse(credential); err != nil {
					t.Fatal("bad generated UUID")
				}
				key, err := st.RealityPrivateKey(&latest)
				if err != nil || key == "" || strings.Contains(w.Body.String(), key) {
					t.Fatal("bad REALITY key handling", err)
				}
			}
		}
	}
}
