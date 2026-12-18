package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"aravpn/internal/accesshub"
	"aravpn/internal/portguard"
)

func TestPortGuardRejectBeforePlanAndApply(t *testing.T) {
	s := ingressTestServer(t)
	s.managementListen = "127.0.0.1:30009"
	t.Setenv("ARA_LOCAL_SUB_RU_PORT", "30003")
	t.Setenv("ARA_PUBLIC_URL", "https://external.example:30000")
	st := accesshub.Status{At: time.Now(), State: "running", TLS: []int{30001, 30011}, Current: accesshub.Settings{Base: 30000, Reality: true},
		Reality: map[int]int{30001: 30000, 30011: 30002}, BindIPs: map[int]string{30001: "127.0.0.1", 30011: "127.0.0.1"},
		Reserved: portguard.Set{{Host: "127.0.0.1", Port: 30006, Use: portguard.Adapter}}}
	path := filepath.Join(s.stateDir, accesshub.StatusFile)
	ingressTestWrite(t, path, st)
	snapshot := ingressTestRequest(t, s, ingressTestPath, "GET", nil, 200)
	if bytes.Contains(snapshot, []byte("127.0.0.1")) || bytes.Contains(snapshot, []byte("reserved_ports")) {
		t.Fatal("private bind metadata exposed")
	}
	req := func(v ingressRequest, want int) []byte {
		t.Helper()
		return ingressTestRequest(t, s, ingressTestPath, "POST", ingressTestJSON(t, v), want)
	}
	for _, base := range []int{30001, 30003, 30004, 30009} {
		b := req(ingressRequest{Settings: accesshub.Settings{Base: base, Reality: true}}, 409)
		if !bytes.Contains(b, []byte("PORT_CONFLICT: Порт")) {
			t.Fatal("missing port diagnostic")
		}
	}
	var plan ingressRequest
	if err := json.Unmarshal(req(ingressRequest{Settings: st.Current}, 200), &plan); err != nil {
		t.Fatal(err)
	}
	// The panel restarts on a newly requested port after an operator's preview.
	s.managementListen = "127.0.0.1:30002"
	if !bytes.Contains(req(plan, 409), []byte("PORT_CONFLICT")) {
		t.Fatal("apply did not recheck ports")
	}
	if _, err := os.Stat(filepath.Join(s.stateDir, accesshub.DesiredFile)); !os.IsNotExist(err) {
		t.Fatal("conflict overwrote settings")
	}
	s.managementListen = "127.0.0.1:30009"
	req(plan, 202)
}
