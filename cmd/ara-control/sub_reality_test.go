package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aravpn/core/fedauth"
	"aravpn/core/transportprofile"
	"aravpn/internal/clientengine"
	"aravpn/internal/service"
)

func TestSubscriptionRealityPublication(t *testing.T) {
	t.Setenv("ARA_LOCAL_SUB_EDGE", "edge")
	t.Setenv("ARA_SUB_CA", "system")
	dir := t.TempDir()
	ident, err := fedauth.LoadOrCreate(dir, "test")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := service.New(service.StateDir{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	st, err := svc.OpenControlStore()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err = st.AddNodeFull("edge", "RU", "ru", 1, "edge.example:29443", "edge.example"); err != nil {
		t.Fatal(err)
	}
	inputs := []service.SubscriptionInput{{Kind: "policy", NodeID: "edge", Transport: "all"}}
	if _, _, err := svc.ProvisionLocalSubscription("acct", "Demo", nil, 0, inputs, nil, "edge", 0); err == nil {
		t.Fatal("missing descriptor was accepted")
	}
	private, pub, sid, err := transportprofile.NewRealityIdentity()
	if err != nil {
		t.Fatal(err)
	}
	descriptor := service.RealityPublic{ServerName: "bridge.example", PublicKey: pub, ShortID: sid, Ports: map[int]int{29443: 30443}}
	path := filepath.Join(dir, "reality-public.json")
	b, _ := json.Marshal(descriptor)
	if err = os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	if svc.RealityPorts()[29443] != 30443 {
		t.Fatal("REALITY unavailable")
	}
	sub, token, err := svc.ProvisionLocalSubscription("acct", "Demo", nil, 0, inputs, nil, "edge", 0)
	if err != nil {
		t.Fatal(err)
	}
	routes, err := st.ListSubscriptionProfiles(sub.ID)
	if err != nil || len(routes) != 1 || routes[0].Transport != "all" {
		t.Fatal("single grant", err)
	}
	s := &server{stateDir: dir, adminPath: "/operator", panelIdent: ident, svc: svc, store: st}
	fetch := func(suffix string, want int) []byte {
		t.Helper()
		r := httptest.NewRequest("GET", "/sub/test"+suffix, nil)
		r.SetPathValue("subscription_service", "sub")
		r.SetPathValue("subscription_token", token)
		w := httptest.NewRecorder()
		s.handleSubFetch(w, r)
		if w.Code != want {
			t.Fatalf("HTTP %d, want %d", w.Code, want)
		}
		return w.Body.Bytes()
	}
	raw, err := base64.StdEncoding.DecodeString(string(fetch("?format=links", 200)))
	if err != nil || bytes.Contains(raw, []byte(private)) {
		t.Fatal("invalid links or private data")
	}
	lines := strings.Split(string(raw), "\n")
	if len(lines) != 3 {
		t.Fatal("want TCP + WS + REALITY")
	}
	u, err := url.Parse(lines[2])
	if err != nil || u.Host != "edge.example:30443" || u.User.Username() == "" {
		t.Fatal("endpoint")
	}
	for k, v := range map[string]string{"security": "reality", "type": "tcp", "encryption": "none", "sni": "bridge.example", "pbk": pub, "sid": sid, "fp": "chrome", "flow": ""} {
		if u.Query().Get(k) != v {
			t.Fatal("URI field", k)
		}
	}
	data := fetch("", 200)
	var catalog map[string]any
	if bytes.Contains(data, []byte(private)) || json.Unmarshal(data, &catalog) != nil {
		t.Fatal("invalid catalog")
	}
	cdir := t.TempDir()
	options := service.FollowOptions{ProfileDir: cdir, ProfileName: "default", EnrolledUUID: u.User.Username(), Transport: "reality"}
	if err = service.ApplyCatalogToProfile(service.StateDir{Root: cdir}, catalog, options); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(filepath.Join(cdir, "default.json"))
	var cp clientengine.Profile
	if err != nil || json.Unmarshal(saved, &cp) != nil || cp.Transport != "reality" || cp.ServerAddr != "edge.example:30443" || cp.RealityPublicKey != pub || cp.RealityShortID != sid {
		t.Fatal("native import")
	}
	config, err := clientengine.ConfigFor(cp)
	if err != nil {
		t.Fatal(err)
	}
	ob := config["outbounds"].([]map[string]any)[0]
	tls := ob["tls"].(map[string]any)
	if ob["flow"] != nil || tls["reality"].(map[string]any)["public_key"] != pub || tls["utls"].(map[string]any)["fingerprint"] != "chrome" || tls["insecure"] != nil {
		t.Fatal("REALITY renderer")
	}
	inputs[0].Transport = "reality"
	if err = svc.SetLocalSubscriptionProfiles(sub.ID, inputs, "edge", 0); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	fetch("?format=links", 409)
	fetch("", 409)
	if err = os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	descriptor.Ports = map[int]int{12345: 30443}
	b, _ = json.Marshal(descriptor)
	if err = os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	fetch("?format=links", 409)
	fetch("", 409)
}
