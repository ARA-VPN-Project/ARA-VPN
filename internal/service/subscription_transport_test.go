package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"aravpn/internal/clientengine"
	"aravpn/internal/controlstore"
	"aravpn/internal/transport"
)

func TestSubscriptionTransportCatalogAndFollow(t *testing.T) {
	const uuid = "11111111-1111-4111-8111-111111111111"
	profs := []controlstore.SubscriptionProfile{
		{Seq: 1, LabelRU: "Тест", LabelEn: "Test", Kind: "transit", NodeID: "nl", IngressAddr: "edge.example:443", SNI: "edge.example", Protocol: "vless", Transport: "both", RoutePort: 32123},
		{Seq: 2, LabelRU: "США", LabelEn: "USA", Kind: "transit", NodeID: "us", IngressAddr: "edge.example:443", SNI: "edge.example", Protocol: "vless", Transport: "ws", RoutePort: 33456},
	}
	view, err := new(Service).SubscriptionCatalogViewPerSNI(&controlstore.Subscription{}, profs, uuid, "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	var fetched map[string]any
	if err = json.Unmarshal(b, &fetched); err != nil {
		t.Fatal(err)
	}
	if err = validateFollowedCatalog(fetched, uuid); err != nil {
		t.Fatal(err)
	}
	entries := fetched["profiles"].([]any)
	if len(entries) != 3 || profs[0].Transport != "both" {
		t.Fatal("route count or stored choices changed")
	}
	for i, mode := range []string{"tcp", "ws", "ws"} {
		pm := entries[i].(map[string]any)
		ob := pm["client_config"].(map[string]any)["outbounds"].([]any)[0].(map[string]any)
		if pm["seq"] != float64(i+1) || pm["transport"] != mode || ob["uuid"] != uuid || ob["packet_encoding"] != "" || ob["server_port"] != []float64{32123, 33456, 32123}[i] || ob["tls"].(map[string]any)["enabled"] != true {
			t.Fatal("wire settings", i)
		}
		if mode == "ws" && ob["transport"].(map[string]any)["path"] != transport.WebSocketPath {
			t.Fatal("ws path")
		}
		if mode == "tcp" && ob["transport"] != nil {
			t.Fatal("unexpected framing on TCP")
		}
	}
	dir := t.TempDir()
	opts := FollowOptions{EnrolledUUID: uuid, Transport: "ws", ProfileName: "default", ProfileDir: dir, ExistingProf: &osProfile{CAPath: "/test/ca.pem", Mode: "proxy"}}
	check := func(want string) {
		t.Helper()
		if err := ApplyCatalogToProfile(StateDir{Root: dir}, fetched, opts); err != nil {
			t.Fatal(err)
		}
		saved, err := os.ReadFile(filepath.Join(dir, "default.json"))
		var p clientengine.Profile
		if err != nil || json.Unmarshal(saved, &p) != nil || p.Transport != want || p.ServerAddr != "edge.example:32123" || p.UUID != uuid || p.CAPath != "/test/ca.pem" || p.Mode != "proxy" {
			t.Fatal("failed to apply profile")
		}
	}
	check("ws")
	opts.ExistingProf = nil
	opts.Transport = ""
	check("ws")
	opts.Transport = "tcp"
	check("tcp")
	opts.Transport = "ws"
	fetched["profiles"] = []any{entries[0], entries[1]}
	if err := ApplyCatalogToProfile(StateDir{}, fetched, opts); err == nil {
		t.Fatal("transport selection jumped to another exit")
	}
	entries[0].(map[string]any)["transport"] = "ws"
	if err := validateFollowedCatalog(fetched, uuid); err == nil {
		t.Fatal("contradictory transport accepted")
	}
}
