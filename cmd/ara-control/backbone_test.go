package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aravpn/internal/backbone"
	"aravpn/internal/backbone/manager"
	"aravpn/internal/controlstore"
	"aravpn/internal/service"
)

// Use the normal store and handler. The test only substitutes a Unix socket
// in a temporary directory, never a service on the developer's host.
func pairFixture(t *testing.T) (*server, *controlstore.Link, backbone.Plan) {
	t.Helper()
	root := t.TempDir()
	runtime, err := os.MkdirTemp("/tmp", "arapt-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(runtime) })
	svc, err := service.New(service.StateDir{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	store, err := svc.OpenControlStore()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	audit, err := controlstore.OpenAudit(root)
	if err != nil {
		t.Fatal(err)
	}
	s := &server{svc: svc, store: store, audit: audit, stateDir: root, edgeStatusPath: filepath.Join(root, "edge.json"),
		backboneRuntime: runtime, token: "fixture", adminPath: "/test-operator", mux: http.NewServeMux()}
	if _, err = store.AddNode("edge", "RU", "ru", 1); err != nil {
		t.Fatal(err)
	}
	if _, err = store.AddNode("exit", "NL", "foreign", 2); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, proto := range []string{"trojan", "hysteria2", "vless"} {
		in := service.TransitProfileInput{NodeID: "exit", Protocol: proto, Security: "tls", GenerateSecret: true}
		in.TLS.ServerName = "exit.example"
		p, h, e := svc.TransitPlanAddProfile(in, time.Now())
		if e != nil {
			t.Fatal(e)
		}
		done, e := svc.TransitApply(p.ID, h)
		if e != nil {
			t.Fatal(e)
		}
		ids = append(ids, done.Summary["profile"])
	}
	link, err := store.AddLinkWithOrder("edge", "exit", "", 1, nil, controlstore.TransportOrder{ProfileIDs: ids, Auto: true})
	if err != nil {
		t.Fatal(err)
	}
	s.routes()
	key := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	p := backbone.Pair{Version: 1, Name: "test", LinkID: link.ID, Slot: 11, Port: 51900, Mode: backbone.Auto,
		Subnet: netip.MustParsePrefix("10.77.82.0/28"), Paths: []string{"ipip", "gre"}, TCP: []int{20441, 20443}, UDP: []int{20442},
		Edge: backbone.Peer{IPv4: netip.MustParseAddr("192.0.2.10"), PublicKey: key(1)},
		Exit: backbone.Peer{IPv4: netip.MustParseAddr("192.0.2.20"), PublicKey: key(2)}}
	plan, err := p.Plan()
	if err != nil {
		t.Fatal(err)
	}
	return s, link, plan
}

func TestBackboneAPI(t *testing.T) {
	s, l, plan := pairFixture(t)
	req := func(method, path string, v any, authenticated bool, want int) []byte {
		t.Helper()
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		r := httptest.NewRequest(method, "/api/v1/links/"+path, bytes.NewReader(b))
		if authenticated {
			r.Header.Set("Authorization", "Bearer "+s.token)
		}
		w := httptest.NewRecorder()
		s.mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s HTTP %d want %d", path, w.Code, want)
		}
		return w.Body.Bytes()
	}
	p := plan.Config
	req("GET", "backbones", nil, false, 401)
	req("POST", "backbone-mode", nil, false, 401)
	req("POST", "backbone-plan", p, false, 401)
	req("POST", "backbone-plan", map[string]string{"private_key": "untrusted"}, true, 400)
	ok := req("POST", "backbone-plan", p, true, 200)
	var reply struct {
		Plan backbone.Plan `json:"plan"`
	}
	if json.Unmarshal(ok, &reply) != nil || reply.Plan.Hash != plan.Hash {
		t.Fatal("panel and CLI disagree about plan")
	}
	if files, _ := os.ReadDir(s.backboneRuntime); len(files) != 0 {
		t.Fatal("planning wrote state")
	}
	p.LinkID = "unknown"
	req("POST", "backbone-plan", p, true, 409)
	p = plan.Config
	p.TCP = []int{22}
	req("POST", "backbone-plan", p, true, 400)
	dir := filepath.Join(s.backboneRuntime, "test-edge")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ms := 42.75
	status := backbone.Status{Name: "test", LinkID: l.ID, Hash: plan.Hash, At: time.Now(), Side: "edge", Mode: "auto", Route: "direct", Preferred: "ipip", AutoAvailable: true,
		Paths: []backbone.LaneStatus{{Kind: "ipip", State: "healthy", RTT: &ms}, {Kind: "gre", State: "down"}}}
	save := func(st backbone.Status) error {
		b, e := json.Marshal(st)
		if e != nil {
			return e
		}
		return os.WriteFile(filepath.Join(dir, "status.json"), b, 0600)
	}
	if err := save(status); err != nil {
		t.Fatal(err)
	}
	result := string(req("GET", "backbones", nil, true, 200))
	if strings.Contains(result, "public_key") || strings.Contains(result, "192.0.2.") || !strings.Contains(result, "42.75") {
		t.Fatal("expected only typed non-secret measurements")
	}
	mode := map[string]any{"link_id": l.ID, "name": "test", "mode": "auto", "preferred": "gre", "hash": "stale"}
	req("POST", "backbone-mode", mode, true, 409)
	mode["hash"] = plan.Hash
	mode["preferred"] = "other"
	req("POST", "backbone-mode", mode, true, 400)
	mode["preferred"] = "gre"
	mode["command"] = "not a valid field"
	req("POST", "backbone-mode", mode, true, 400)
	delete(mode, "command")
	listener, err := net.Listen("unix", filepath.Join(dir, "control.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var done = make(chan error, 1)
	go func(st backbone.Status) {
		c, e := listener.Accept()
		if e != nil {
			done <- e
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		var pref manager.Preference
		if e = json.NewDecoder(c).Decode(&pref); e != nil {
			done <- e
			return
		}
		st.Preferred = pref.Preferred
		if e = save(st); e != nil {
			done <- e
			return
		}
		done <- json.NewEncoder(c).Encode(map[string]bool{"ok": true})
	}(status)
	req("POST", "backbone-mode", mode, true, 200)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	status.At = time.Now().Add(-time.Hour)
	if err := save(status); err != nil {
		t.Fatal(err)
	}
	result = string(req("GET", "backbones", nil, true, 200))
	if strings.Contains(result, "42.75") || !strings.Contains(result, "stale") {
		t.Fatal("old sample looks live")
	}
	req("POST", "backbone-mode", mode, true, 409)
	if err := s.store.RevokeLink(l.ID); err != nil {
		t.Fatal(err)
	}
	req("POST", "backbone-plan", plan.Config, true, 409)
	if strings.Contains(string(req("GET", "backbones", nil, true, 200)), plan.Hash) {
		t.Fatal("revoked link visible")
	}
}
