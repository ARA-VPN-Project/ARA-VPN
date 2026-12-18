package service

import (
	"aravpn/core/transportprofile"
	"bytes"
	"encoding/json"
	"github.com/google/uuid"
	"strings"
	"testing"
	"time"
)

func TestTransitStreamSwitchAndRestore(t *testing.T) {
	svc := transitTestService(t)
	st, err := svc.OpenControlStore()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	l := mustLink(t, st, "edge-ru", "foreign-a")
	var wsID, switchID string
	for _, mode := range []string{"ws", "grpc"} {
		in := TransitProfileInput{NodeID: "foreign-a", Protocol: "vless", Security: "tls", TLS: tlsParams(), Secret: "fixture-value"}
		in.Stream = mode
		p, hash, err := svc.TransitPlanAddProfile(in, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(p.Changes), in.Secret) || !strings.Contains(string(p.Changes), mode) {
			t.Fatal("bad plan")
		}
		r, err := svc.TransitApply(p.ID, hash)
		if err != nil {
			t.Fatal(err)
		}
		id := r.Summary["profile"]
		if mode == "ws" {
			wsID = id
		}
		p, hash, err = svc.TransitPlanSetLinkProfile(l.ID, id, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err = svc.TransitApply(p.ID, hash); err != nil {
			t.Fatal(err)
		}
		switchID = p.ID
		adapter, exit, err := svc.TransitRender(l.ID, testEndpoint(), "127.0.0.1", 1172, "/srv.crt", "/srv.key")
		if err != nil {
			t.Fatal(err)
		}
		for _, obj := range []map[string]any{adapter["outbounds"].([]map[string]any)[0], exit["inbounds"].([]map[string]any)[0]} {
			tr := obj["transport"].(map[string]any)
			if tr["type"] != mode || mode == "ws" && tr["path"] != "/ara" || mode == "grpc" && tr["service_name"] != "ara.Transit" {
				t.Fatal("stream mismatch")
			}
		}
	}
	if _, err = svc.TransitRollback(switchID, time.Now()); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetLink(l.ID)
	if err != nil || got.ProfileID == nil || *got.ProfileID != wsID {
		t.Fatal("rollback failed", err)
	}
}

func TestTransitDocStreams(t *testing.T) {
	svc := transitTestService(t)
	t.Setenv("ARA_TEST_TRANSIT", "test-value")
	doc := TopologyDoc{TransportProfiles: []TransportProfileDoc{{Ref: "test-grpc", NodeID: "foreign-b", Protocol: "trojan", TLS: tlsParams(), PasswordEnv: "ARA_TEST_TRANSIT", StreamOptions: transportprofile.StreamOptions{Stream: "grpc"}}}}
	p, h, err := svc.TopologyPlan(&doc, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(p.Changes), "ara.Transit") {
		t.Fatal("default service missing from plan")
	}
	if _, err = svc.TopologyApply(p.ID, h); err != nil {
		t.Fatal(err)
	}
	doc.TransportProfiles[0].GRPCService = "another.Service"
	p, h, err = svc.TopologyPlan(&doc, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.TopologyApply(p.ID, h); err == nil {
		t.Fatal("silent stream change under old ref")
	}
}

func TestTransitCandidateIsIndependent(t *testing.T) {
	svc := transitTestService(t)
	st, err := svc.OpenControlStore()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	l := mustLink(t, st, "edge-ru", "foreign-a")
	profile := TransitProfileInput{NodeID: "foreign-a", Protocol: "trojan", Security: "tls", TLS: tlsParams(), Secret: "fixture-value"}
	profile.Stream = "ws"
	p, h, err := svc.TransitPlanAddProfile(profile, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r, err := svc.TransitApply(p.ID, h)
	if err != nil {
		t.Fatal(err)
	}
	id := r.Summary["profile"]
	if _, _, err = svc.TransitRenderCandidate(l.ID, id, testEndpoint(), "127.0.0.1", 1172, "/srv.crt", "/srv.key"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = svc.TransitRenderCandidate(l.ID, id, testEndpoint(), "0.0.0.0", 1172, "/srv.crt", "/srv.key"); err == nil {
		t.Fatal("public SOCKS adapter")
	}
	if got, err := st.GetLink(l.ID); err != nil || got.ProfileID != nil {
		t.Fatal("candidate changed the active link", err)
	}
	if _, err = st.SetLinkProfile(l.ID, &id); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.TransitRollback(p.ID, time.Now()); err == nil {
		t.Fatal("rollback revoked a bound profile")
	}
	current, err := st.GetTransportProfile(id)
	if err != nil || current.RevokedAt != nil {
		t.Fatal("bound profile should still be active", err)
	}
}

func TestTransitRealityKeys(t *testing.T) {
	svc := transitTestService(t)
	st, err := svc.OpenControlStore()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	l := mustLink(t, st, "edge-ru", "foreign-a")
	profile := TransitProfileInput{NodeID: "foreign-a", Protocol: "vless", Security: "reality", TLS: transportprofile.TLS{ServerName: "exit.example", RealityHandshakePort: 8443, Flow: transportprofile.FlowVision}, Secret: uuid.NewString()}
	p, h, err := svc.TransitPlanAddProfile(profile, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r, err := svc.TransitApply(p.ID, h)
	if err != nil {
		t.Fatal(err)
	}
	id := r.Summary["profile"]
	got, err := st.GetTransportProfile(id)
	if err != nil {
		t.Fatal(err)
	}
	key, err := st.RealityPrivateKey(got)
	if err != nil || key == "" {
		t.Fatal("no key", err)
	}
	adapter, exit, err := svc.TransitRenderCandidate(l.ID, id, testEndpoint(), "127.0.0.1", 1172, "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, obj := range []any{p, r, got, profile} {
		b, _ := json.Marshal(obj)
		if bytes.Contains(b, []byte(key)) || bytes.Contains(b, []byte(profile.Secret)) {
			t.Fatal("secret in plan, response or profile")
		}
	}
	a, _ := json.Marshal(adapter)
	b, _ := json.Marshal(exit)
	if bytes.Contains(a, []byte(key)) || !bytes.Contains(b, []byte(key)) || !bytes.Contains(a, []byte(got.TLS.RealityPublicKey)) || !bytes.Contains(a, []byte("xudp")) {
		t.Fatal("wrong key direction or encoding")
	}
	if err = st.DeleteTransitSecret(id); err != nil {
		t.Fatal(err)
	}
	if _, err = st.RealityPrivateKey(got); err == nil {
		t.Fatal("private key left after secret deletion")
	}
}
