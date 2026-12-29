package service

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"aravpn/core/transportprofile"
	"aravpn/internal/controlstore"
)

func TestTransitAlternativesStageSwitchRollback(t *testing.T) {
	svc := transitTestService(t)
	st, err := svc.OpenControlStore()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	l := mustLink(t, st, "edge-ru", "foreign-a")
	var ids []string
	for _, proto := range []string{"trojan", "hysteria2", "vless"} {
		input := TransitProfileInput{NodeID: l.ExitID, Protocol: proto, Security: "tls", TLS: tlsParams(), GenerateSecret: true}
		if proto == "vless" {
			input.Security = "reality"
			input.TLS = transportprofile.TLS{ServerName: "exit.example", RealityHandshakePort: 443}
		}
		p, h, err := svc.TransitPlanAddProfile(input, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		r, err := svc.TransitApply(p.ID, h)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, r.Summary["profile"])
	}
	stage := func(requested []string, port int, host string) ([]string, error) {
		return svc.TransitStageAlternatives(l.ID, requested, transportprofile.Endpoint{Host: "192.0.2.10", Port: 30001}, host, port, "/test/cert", "/test/key", t.TempDir())
	}
	for _, port := range []int{-1, 1023, 65534, 65536} {
		if _, err = stage(ids, port, "127.0.0.1"); err == nil {
			t.Fatal("bad port accepted")
		}
	}
	if _, err = stage(ids, 30002, "0.0.0.0"); err == nil {
		t.Fatal("non-loopback adapter accepted")
	}
	if _, err = stage(ids, 30002, "::1"); err == nil {
		t.Fatal("unsupported adapter address accepted")
	}
	files, err := stage(ids, 31000, "127.0.0.1")
	if err != nil || len(files) != 7 {
		t.Fatal("failed to stage", err)
	}
	if actual, err := st.GetLink(l.ID); err != nil || !l.SameSelection(actual) {
		t.Fatal("staging changed the active link")
	}
	read := func(path string) []byte {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatal("insecure output", err)
		}
		return b
	}
	manifest := read(files[6])
	var d transitDescriptor
	if json.Unmarshal(manifest, &d) != nil || d.LinkID != l.ID || d.ExitID != l.ExitID || len(d.Adapters) != 3 || filepath.Base(files[6]) != l.ExitID+".json" {
		t.Fatal("invalid deployment")
	}
	if bytes.Contains(manifest, []byte("192.0.2.10")) || bytes.Contains(manifest, []byte("exit.example")) {
		t.Fatal("deployment descriptor should not expose the external host")
	}
	legacy, e := svc.StageTransitForEdge(l.ID, ids, transportprofile.Endpoint{Host: "192.0.2.10", Port: 30001}, "127.0.0.1", 31000, "/test/cert", "/test/key", t.TempDir(), true)
	if e != nil || len(legacy) != 7 {
		t.Fatal("failed to stage legacy deployment", e)
	}
	oldDescriptor := read(legacy[6])
	if bytes.Contains(oldDescriptor, []byte("service_port")) || bytes.Contains(oldDescriptor, []byte("network")) {
		t.Fatal("legacy descriptor contains fields older Edge cannot read")
	}
	for i, a := range d.Adapters {
		network := "tcp"
		if a.ProfileID == ids[1] {
			network = "udp"
		}
		if a.ServicePort != 30001+i || a.Network != network {
			t.Fatalf("bad standby port hint for %s: %s %d", a.ProfileID, a.Network, a.ServicePort)
		}
		if !bytes.Equal(read(files[2*i]), read(legacy[2*i])) || !bytes.Equal(read(files[2*i+1]), read(legacy[2*i+1])) {
			t.Fatal("the legacy descriptor option changed the actual adapters")
		}
		if i > 0 && a.ProfileID <= d.Adapters[i-1].ProfileID {
			t.Fatal("unstable ports")
		}
		secret, err := st.TransitSecret(a.ProfileID)
		if err != nil || bytes.Contains(manifest, []byte(secret)) {
			t.Fatal("deployment includes secret")
		}
		adapter, inbound := read(files[2*i]), read(files[2*i+1])
		if !bytes.Contains(adapter, []byte(secret)) || !bytes.Contains(inbound, []byte(secret)) || bytes.Contains(adapter, []byte("private_key")) {
			t.Fatal("credential mismatch")
		}
		if bytes.Contains(inbound, []byte("private_key")) != (a.ProfileID == ids[2]) {
			t.Fatal("wrong listener includes REALITY key")
		}
	}
	p, h, err := svc.TransitPlanSetLinkOrder(l.ID, "", controlstore.TransportOrder{ProfileIDs: ids, Auto: true}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.TransitApply(p.ID, h); err != nil {
		t.Fatal(err)
	}
	automatic, err := st.GetLink(l.ID)
	if err != nil || !automatic.Auto {
		t.Fatal("auto failed", err)
	}
	pin, hash, err := svc.TransitPlanSetLinkProfile(l.ID, ids[1], time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.TransitApply(pin.ID, hash); err != nil {
		t.Fatal(err)
	}
	files, err = stage(nil, 31000, "127.0.0.1")
	if err != nil || !bytes.Equal(manifest, read(files[6])) {
		t.Fatal("pin changed the adapter mapping", err)
	}
	if _, err = svc.TransitRollback(p.ID, time.Now()); err == nil {
		t.Fatal("stale rollback succeeded")
	}
	if _, err = svc.TransitRollback(pin.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if actual, err := st.GetLink(l.ID); err != nil || !automatic.SameSelection(actual) {
		t.Fatal("order not restored")
	}
	if _, err = svc.TransitRollback(p.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if actual, err := st.GetLink(l.ID); err != nil || !l.SameSelection(actual) {
		t.Fatal("legacy binding not restored")
	}
}
