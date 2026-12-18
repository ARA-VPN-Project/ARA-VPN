package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"aravpn/internal/service"
)

// The UI uses the same authenticated path for the first link and later views.
// Neither a preview nor a QR format change is authority to invalidate anything.
func TestDeviceLinkViewAndExplicitRotation(t *testing.T) {
	s := ingressTestServer(t)
	t.Setenv("ARA_PUBLIC_URL", "https://panel.example")
	t.Setenv("ARA_SUB_CA", "system")
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var err error
	s.svc, err = service.New(service.StateDir{Root: s.stateDir})
	check(err)
	s.panelIdent, err = s.svc.PanelInit("demo")
	check(err)
	s.store, err = s.svc.OpenControlStore()
	check(err)
	defer s.store.Close()
	_, err = s.store.AddNodeFull("edge", "RU", "ru", 1, "edge.example:29443", "edge.example")
	check(err)
	sub, main, err := s.svc.ProvisionLocalSubscription("demo", "family", nil, 0, []service.SubscriptionInput{{Kind: "policy", NodeID: "edge"}}, nil, "edge", 0)
	check(err)
	check(s.saveSubscriptionLink(sub.ID, main))
	type result struct {
		ID               string `json:"device_id"`
		URL              string `json:"url"`
		Token            string `json:"token"`
		RequiresRotation bool   `json:"requires_rotation"`
	}
	device := func(action, id string, want int) result {
		t.Helper()
		args := map[string]string{"id": sub.ID, "device_id": id, "action": action, "name": "Phone"}
		b := ingressTestRequest(t, s, "/api/v1/subscriptions/device-access", "POST", ingressTestJSON(t, args), want)
		var got result
		check(json.Unmarshal(b, &got))
		return got
	}
	qr := func(url string, want int) {
		t.Helper()
		for _, suffix := range []string{"", "?format=links", "?format=links&protocol=vless"} {
			b := ingressTestRequest(t, s, "/api/v1/subscriptions/qr", "POST", ingressTestJSON(t, map[string]string{"url": url + suffix}), want)
			if want == 200 && !bytes.Contains(b, []byte(`"png"`)) {
				t.Fatal("missing QR")
			}
		}
	}
	fetch := func(token string, want int) []byte {
		t.Helper()
		w := httptest.NewRecorder()
		s.mux.ServeHTTP(w, httptest.NewRequest("GET", "https://panel.example/sub/"+token, nil))
		if w.Code != want {
			t.Fatalf("public fetch: got %d want %d", w.Code, want)
		}
		if want != 200 {
			return nil
		}
		var catalog struct{ Profiles json.RawMessage }
		check(json.Unmarshal(w.Body.Bytes(), &catalog))
		if len(catalog.Profiles) < 3 {
			t.Fatal("empty catalog")
		}
		return catalog.Profiles
	}
	a := device("add", "", 201)
	b := device("add", "", 201)
	if a.URL == "" || a.URL == b.URL {
		t.Fatal("expected independent URLs")
	}
	before := fetch(a.Token, 200)
	primary := fetch(main, 200)
	qr(a.URL, 200)
	if got := device("link", a.ID, 200); got != a {
		t.Fatal("preview rotated device link")
	}
	device("rotate-link", a.ID, 401)
	fetch(a.Token, 200)
	next := device("rotate-link", a.ID, 200)
	if next.Token == "" || next.Token == a.Token {
		t.Fatal("explicit reissue did not issue a new token")
	}
	fetch(a.Token, 401)
	qr(a.URL, 409)
	qr(next.URL, 200)
	if !bytes.Equal(before, fetch(next.Token, 200)) || !bytes.Equal(primary, fetch(main, 200)) {
		t.Fatal("catalog changed on URL rotation")
	}
	if device("link", a.ID, 200) != next || device("link", b.ID, 200) != b {
		t.Fatal("unrelated device or reissued URL changed")
	}
	fetch(b.Token, 200)
	saved := ingressTestRequest(t, s, "/api/v1/subscriptions/link?id="+sub.ID, "GET", nil, 200)
	if !bytes.Contains(saved, []byte(main)) {
		t.Fatal("saved primary link affected")
	}
	legacy, err := s.store.IssueSubscriptionDeviceLink(sub.ID, s.panelIdent.PanelID, a.ID)
	check(err)
	got := device("link", a.ID, 200)
	if !got.RequiresRotation || got.URL != "" || got.Token != "" {
		t.Fatal("unrecoverable legacy token was silently replaced")
	}
	fetch(legacy, 200)
	device("rotate-link", a.ID, 200)
	fetch(legacy, 401)
	log, err := os.ReadFile(filepath.Join(s.stateDir, "audit.jsonl"))
	check(err)
	for _, token := range []string{a.Token, b.Token, next.Token, legacy, main} {
		if bytes.Contains(log, []byte(token)) {
			t.Fatal("link leaked to audit")
		}
	}
}
