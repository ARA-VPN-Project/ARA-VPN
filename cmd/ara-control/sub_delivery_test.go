package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"aravpn/core/fedauth"
	"aravpn/core/transportprofile"
	"aravpn/internal/accesshub"
	"aravpn/internal/controlstore"
	"aravpn/internal/service"
)

// The operator must not be offered a format just because a different
// listener of the same Edge supports it. Run the real handlers in memory.
func TestSubscriptionDeliveryPreview(t *testing.T) {
	t.Setenv("ARA_LOCAL_SUB_EDGE", "edge")
	t.Setenv("ARA_LOCAL_SUB_RU_PORT", "29444")
	t.Setenv("ARA_LOCAL_TROJAN", "")
	t.Setenv("ARA_SUB_CA", "system")
	t.Setenv("ARA_PUBLIC_URL", "https://control.example")
	dir := t.TempDir()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ident, err := fedauth.LoadOrCreate(dir, "owner")
	check(err)
	svc, err := service.New(service.StateDir{Root: dir})
	check(err)
	st, err := svc.OpenControlStore()
	check(err)
	defer st.Close()
	_, err = st.AddNodeFull("edge", "RU", "ru", 1, "edge.example:29443", "edge.example")
	check(err)
	s := &server{stateDir: dir, adminPath: "/operator", panelIdent: ident, svc: svc, store: st}
	write := func(name string, v any) {
		t.Helper()
		b, err := json.Marshal(v)
		check(err)
		check(os.WriteFile(filepath.Join(dir, name), b, 0600))
	}
	_, pub, sid, err := transportprofile.NewRealityIdentity()
	check(err)
	write("reality-public.json", service.RealityPublic{ServerName: "bridge.example", PublicKey: pub, ShortID: sid, Ports: map[int]int{29443: 30443}})
	hub := accesshub.Status{At: time.Now(), State: "ready", TLS: []int{29443}, Trojan: true,
		Reality: map[int]int{29443: 30443}, Hysteria: map[int]bool{29443: true}, AnyTLS: map[int]int{29443: 30444}}
	write(accesshub.StatusFile, hub)
	route := service.SubscriptionInput{Kind: "direct", NodeID: "edge", Transport: "both", Protocols: "mixed"}
	sub, token, err := svc.ProvisionLocalSubscription("demo", "Demo", nil, 0, []service.SubscriptionInput{route}, nil, "edge", 29444)
	check(err)
	device, extra, err := st.ProvisionSubscriptionDevice(sub.ID, ident.PanelID, "Second")
	check(err)
	request := func(key, suffix string, preview bool, want int) map[string]int {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"url": "https://control.example/sub/" + key + suffix, "formats_only": preview})
		w := httptest.NewRecorder()
		s.handleSubscriptionQR(w, httptest.NewRequest("POST", "/api/v1/subscriptions/qr", bytes.NewReader(b)))
		if w.Code != want {
			t.Fatalf("preview %v suffix %s got %d want %d", preview, suffix, w.Code, want)
		}
		if want != 200 {
			return nil
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cacheable QR or preview")
		}
		var result struct {
			Formats map[string]int `json:"formats"`
			PNG     []byte         `json:"png"`
		}
		check(json.Unmarshal(w.Body.Bytes(), &result))
		if preview {
			if len(result.PNG) > 0 || strings.Contains(w.Body.String(), key) || strings.Contains(w.Body.String(), device.VlessUUID) {
				t.Fatal("secret in preview")
			}
		} else if len(result.PNG) == 0 {
			t.Fatal("empty image")
		}
		return result.Formats
	}
	expect := func(key string, want map[string]int) {
		t.Helper()
		got := request(key, "", true, 200)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("formats %v, want %v", got, want)
		}
		// Every advertised link must fetch the number of entries shown.
		for mode, count := range got {
			suffix := "?format=links&protocol=" + mode
			if mode == "mobile" {
				suffix = "?format=links"
			}
			if mode == "ara" {
				suffix = ""
			}
			request(key, suffix, false, 200)
			w := httptest.NewRecorder()
			r := httptest.NewRequest("GET", "/sub/synthetic"+suffix, nil)
			r.SetPathValue("subscription_service", "sub")
			r.SetPathValue("subscription_token", key)
			s.handleSubFetch(w, r)
			if w.Code != 200 {
				t.Fatalf("advertised %s fetch %d", mode, w.Code)
			}
			n := 0
			if mode == "ara" {
				var catalog struct {
					Profiles []any `json:"profiles"`
				}
				check(json.Unmarshal(w.Body.Bytes(), &catalog))
				n = len(catalog.Profiles)
			} else {
				raw, err := base64.StdEncoding.DecodeString(w.Body.String())
				check(err)
				if len(raw) > 0 {
					n = 1 + bytes.Count(raw, []byte("\n"))
				}
			}
			if n != count {
				t.Fatalf("advertised %s count %d fetched %d", mode, count, n)
			}
		}
	}
	tlsOnly := map[string]int{"mobile": 2, "ara": 2, "vless": 2, "mixed": 2}
	expect(token, tlsOnly)
	expect(extra, tlsOnly)
	for _, mode := range []string{"trojan", "hysteria2", "anytls", "vless-trojan", "vless-hysteria2", "vless-anytls", "trojan-hysteria2"} {
		request(extra, "?format=links&protocol="+mode, false, 409)
	}
	_, err = st.AddNodeFull("nl", "NL", "foreign", 2, "", "")
	check(err)
	_, err = st.AddLink("edge", "nl", "tcp", 2, nil)
	check(err)
	pinned := service.SubscriptionInput{Kind: "transit", NodeID: "nl", EdgeNodeID: "edge", Transport: "ws", Protocols: "mixed"}
	check(svc.SetLocalSubscriptionProfiles(sub.ID, []service.SubscriptionInput{route, pinned}, "edge", 29444))
	port, ok := st.RoutePortOf("edge", "nl")
	if !ok {
		t.Fatal("missing route port")
	}
	hub.TLS = append(hub.TLS, port)
	hub.Hysteria[port] = true
	write(accesshub.StatusFile, hub)
	expect(extra, map[string]int{"mobile": 5, "ara": 3, "vless": 3, "mixed": 5, "trojan": 1, "hysteria2": 1,
		"vless-trojan": 4, "vless-hysteria2": 4, "trojan-hysteria2": 2})
	request(extra, "?format=links&protocol=anytls", false, 409)
	route.Kind = "policy"
	route.Transport = "tcp"
	route.Protocols = "only:hysteria2,anytls"
	check(svc.SetLocalSubscriptionProfiles(sub.ID, []service.SubscriptionInput{route}, "edge", 29444))
	secondary := map[string]int{"mobile": 2, "mixed": 2, "hysteria2": 1, "anytls": 1}
	expect(token, secondary)
	expect(extra, secondary)
	request(extra, "", false, 409)
	for _, forbidden := range []string{"vless", "trojan", "vless-trojan", "vless-anytls", "vless-hysteria2"} {
		request(extra, "?format=links&protocol="+forbidden, false, 409)
	}
	route.Protocols = "only:trojan,hysteria2,anytls"
	check(svc.SetLocalSubscriptionProfiles(sub.ID, []service.SubscriptionInput{route}, "edge", 29444))
	expect(extra, map[string]int{"mobile": 3, "mixed": 3, "trojan": 1, "anytls": 1, "hysteria2": 1, "trojan-hysteria2": 2})
	route.Protocols = "only:tcp,ws,reality,trojan,hysteria2,anytls"
	check(svc.SetLocalSubscriptionProfiles(sub.ID, []service.SubscriptionInput{route}, "edge", 29444))
	expect(extra, map[string]int{"mobile": 6, "ara": 3, "vless": 3, "mixed": 6, "trojan": 1, "hysteria2": 1, "anytls": 1,
		"vless-anytls": 4, "vless-trojan": 4, "vless-hysteria2": 4, "trojan-hysteria2": 2})
	hub.At = time.Now().Add(-time.Minute)
	write(accesshub.StatusFile, hub)
	before, err := st.ListSubscriptionProfiles(sub.ID)
	check(err)
	rename := route
	rename.ClientName = "Offline edit"
	rename.Edit = &controlstore.ProfileEdit{Revision: controlstore.ProfileRevision(before), Seq: 1}
	check(svc.SetLocalSubscriptionProfiles(sub.ID, []service.SubscriptionInput{rename}, "edge", 29444))
	after, err := st.ListSubscriptionProfiles(sub.ID)
	check(err)
	if len(after) != 1 || after[0].LabelRU != rename.ClientName || after[0].Protocols != route.Protocols {
		t.Fatal("offline rename changed grant")
	}
	route.Protocols = "only:anytls"
	if svc.SetLocalSubscriptionProfiles(sub.ID, []service.SubscriptionInput{route}, "edge", 29444) == nil {
		t.Fatal("stale gateway accepted")
	}
	expect(extra, tlsOnly)
	hub.At = time.Now()
	write(accesshub.StatusFile, hub)
	route.Transport = "reality"
	route.Protocols = "vless"
	check(svc.SetLocalSubscriptionProfiles(sub.ID, []service.SubscriptionInput{route}, "edge", 29444))
	expect(extra, map[string]int{"mobile": 1, "ara": 1, "vless": 1, "mixed": 1})
	request(extra, "?format=links&protocol=trojan", false, 409)
	request(extra, "?format=links&protocol=hysteria2", false, 409)
	request(extra, "?format=links&protocol=anytls", false, 409)
	hub.At = time.Now().Add(-time.Minute)
	write(accesshub.StatusFile, hub)
	expect(extra, map[string]int{})
	request(extra, "", false, 409)
	request(extra, "?format=links&protocol=mixed", false, 409)
	hub.At = time.Now()
	write(accesshub.StatusFile, hub)
	route.Transport = "all"
	check(svc.SetLocalSubscriptionProfiles(sub.ID, []service.SubscriptionInput{route}, "edge", 29444))
	expect(extra, map[string]int{"mobile": 3, "ara": 3, "vless": 3, "mixed": 6, "trojan": 1, "hysteria2": 1, "anytls": 1,
		"vless-anytls": 4, "vless-trojan": 4, "vless-hysteria2": 4, "trojan-hysteria2": 2})
	hub.At = time.Now().Add(-time.Minute)
	write(accesshub.StatusFile, hub)
	request(extra, "?format=links&protocol=anytls", false, 409)
	expect(extra, tlsOnly)
	t.Setenv("ARA_SUB_CA", "")
	expect(extra, map[string]int{"ara": 2})
	request(extra, "?format=links", false, 409)
	check(st.SetSubscriptionDeviceExpiry(sub.ID, ident.PanelID, device.ID, time.Now().Unix()-1))
	request(extra, "", true, 409)
	request(extra, "", false, 409)
	request(token, "", false, 200)
	check(st.SetSubscriptionDeviceExpiry(sub.ID, ident.PanelID, device.ID, 0))
	check(st.RevokeSubscriptionDevice(sub.ID, ident.PanelID, device.ID))
	request(extra, "", false, 409)
	request(token, "?format=links", true, 400)
	request(strings.Repeat("a", 32), "", true, 409)
	current, _, err := svc.SubscriptionRotateToken(sub.ID, time.Hour)
	check(err)
	request(token, "", false, 200)
	request(current, "", false, 200)
	check(st.RevokeSubscription(sub.ID))
	request(token, "", false, 409)
	request(current, "", false, 409)
}
