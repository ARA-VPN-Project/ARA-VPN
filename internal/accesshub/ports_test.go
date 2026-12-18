package accesshub

import (
	"aravpn/internal/portguard"
	"testing"
)

func TestPortGuardAssignmentAndSharedUDP(t *testing.T) {
	old := map[int]int{443: 31000, 8443: 31002}
	st := Status{TLS: []int{8443, 9443}}
	next, err := AssignPorts(31000, st.TLS, old)
	if err != nil || next[8443] != 31002 || next[9443] != 31004 || len(old) != 2 {
		t.Fatal("historical assignment lost or mutated", err)
	}
	if _, err = AssignPorts(31000, st.TLS, map[int]int{443: 31000, 8443: 31000}); err == nil {
		t.Fatal("accepted duplicate persistent mapping")
	}
	cfg := Settings{Base: 31000, Hysteria2: true, Trojan: true}
	desired, err := CheckPorts(cfg, st, next, nil)
	if err != nil || len(desired) != 2 || !desired[0].UDP || desired[0].Port != 8443 {
		t.Fatal("UDP should share the number with TCP", err)
	}
	if _, err = CheckPorts(cfg, st, next, portguard.Set{{Port: 8443, UDP: true, Use: portguard.Other}}); err == nil {
		t.Fatal("ignored UDP service")
	}
	cfg.AnyTLS = true
	if _, err = CheckPorts(cfg, st, next, portguard.Set{{Port: 31005, Use: portguard.Adapter}}); err == nil {
		t.Fatal("ignored second adapter")
	}
}
