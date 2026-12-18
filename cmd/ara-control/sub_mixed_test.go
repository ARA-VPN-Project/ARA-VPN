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
	"time"

	"aravpn/core/fedauth"
	"aravpn/internal/accesshub"
	"aravpn/internal/service"
	"aravpn/internal/transport"
)

func TestSubscriptionMixedQRAndLinks(t *testing.T) {
	t.Setenv("ARA_LOCAL_SUB_EDGE", "edge")
	t.Setenv("ARA_LOCAL_TROJAN", "")
	t.Setenv("ARA_SUB_CA", "system")
	t.Setenv("ARA_PUBLIC_URL", "https://control.example")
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
	inputs := []service.SubscriptionInput{{Kind: "policy", NodeID: "edge", Transport: "both", Protocols: "mixed"}}
	sub, token, err := svc.ProvisionLocalSubscription("acct", "Demo", nil, 0, inputs, nil, "edge", 0)
	if err != nil {
		t.Fatal(err)
	}
	inputs[0].Transport = ""
	inputs[0].Protocols = ""
	if err = svc.SetLocalSubscriptionProfiles(sub.ID, inputs, "edge", 0); err != nil {
		t.Fatal(err)
	}
	s := &server{stateDir: dir, adminPath: "/operator", panelIdent: ident, svc: svc, store: st}
	status := accesshub.Status{At: time.Now(), State: "ready", TLS: []int{29443}, Trojan: true, Hysteria: map[int]bool{29443: true}, AnyTLS: map[int]int{29443: 30446}}
	save := func() {
		t.Helper()
		b, _ := json.Marshal(status)
		if err := os.WriteFile(filepath.Join(dir, accesshub.StatusFile), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	save()
	base := "https://control.example/sub/" + token
	qr := func(suffix string, want int) {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"url": base + suffix})
		w := httptest.NewRecorder()
		s.handleSubscriptionQR(w, httptest.NewRequest("POST", "/api/v1/subscriptions/qr", bytes.NewReader(b)))
		if w.Code != want {
			t.Fatalf("QR %s: %d want %d", suffix, w.Code, want)
		}
	}
	fetch := func(suffix string, want int) []string {
		t.Helper()
		r := httptest.NewRequest("GET", "/sub/test"+suffix, nil)
		r.SetPathValue("subscription_service", "sub")
		r.SetPathValue("subscription_token", token)
		w := httptest.NewRecorder()
		s.handleSubFetch(w, r)
		if w.Code != want {
			t.Fatalf("links %s: %d want %d", suffix, w.Code, want)
		}
		if want != 200 {
			return nil
		}
		raw, err := base64.StdEncoding.DecodeString(w.Body.String())
		if err != nil {
			t.Fatal("not Base64")
		}
		return strings.Split(string(raw), "\n")
	}
	for _, tc := range []struct{ name, schemes string }{
		{"", "vless vless trojan hysteria2 anytls"},
		{"vless", "vless vless"}, {"trojan", "trojan"}, {"hysteria2", "hysteria2"}, {"anytls", "anytls"},
		{"mixed", "vless vless trojan hysteria2 anytls"},
		{"vless-trojan", "vless vless trojan"}, {"vless-hysteria2", "vless vless hysteria2"},
		{"trojan-hysteria2", "trojan hysteria2"}, {"vless-anytls", "vless vless anytls"},
	} {
		suffix := "?format=links"
		if tc.name != "" {
			suffix += "&protocol=" + tc.name
		}
		qr(suffix, 200)
		links := fetch(suffix, 200)
		var schemes []string
		uuid, err := st.SubscriptionDeviceUUID(sub.ID, "", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		for _, link := range links {
			u, err := url.Parse(link)
			if err != nil || u.Hostname() != "edge.example" || u.Query().Get("sni") != "edge.example" || u.Query().Get("insecure") != "" {
				t.Fatal("invalid TLS settings")
			}
			schemes = append(schemes, u.Scheme)
			want := map[string]string{"vless": uuid, "trojan": transport.TrojanPassword(uuid), "hysteria2": accesshub.HysteriaPassword(uuid), "anytls": accesshub.AnyTLSPassword(uuid)}[u.Scheme]
			if want == "" || u.User.Username() != want {
				t.Fatal("protocol credential mismatch")
			}
			expectedPort := "29443"
			if u.Scheme == "anytls" {
				expectedPort = "30446"
			}
			if u.Port() != expectedPort {
				t.Fatal("wrong listener port")
			}
		}
		if strings.Join(schemes, " ") != tc.schemes {
			t.Fatalf("mode %q: %v", tc.name, schemes)
		}
	}
	for _, bad := range []string{"?format=links&protocol=unknown", "?format=links&protocol=", "?format=links&protocol=trojan&protocol=vless", "?format=links#fragment", "?format=links&secret=other"} {
		qr(bad, 400)
	}
	fetch("?format=links&protocol=unknown", 400)
	fetch("?format=links&protocol=trojan&protocol=vless", 400)
	status.At = time.Now().Add(-time.Minute)
	save()
	if len(fetch("?format=links", 200)) != 2 {
		t.Fatal("stale gateway advertised")
	}
	fetch("?format=links&protocol=anytls", 409)
	fetch("?format=links&protocol=hysteria2", 409)
	t.Setenv("ARA_SUB_CA", "")
	fetch("?format=links&protocol=mixed", 409)
}
