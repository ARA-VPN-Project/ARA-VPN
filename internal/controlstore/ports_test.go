package controlstore

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"aravpn/internal/portguard"
)

func TestPortGuardStableRoutesAndScope(t *testing.T) {
	st := openFedStore(t)
	t.Setenv("ARA_LOCAL_SUB_EDGE", "edge")
	base := RoutePortHashBase("exit")
	t.Setenv("ARA_LOCAL_SUB_RU_PORT", strconv.Itoa(base+1))
	address := fmt.Sprintf("edge.example:%d", base)
	if _, err := st.AddNodeFull("edge", "RU", "ru", 1, address, "edge.example"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetNodeIngress("edge", address, "edge.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddNodeFull("other", "NL", "foreign", 2, fmt.Sprintf("other.example:%d", base), "other.example"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetNodeIngress("other", strings.ToUpper(address), "other.example"); err == nil {
		t.Fatal("duplicate endpoint accepted")
	}
	port, err := st.AllocateRoutePort("edge", "exit")
	if err != nil || port == base || port == base+1 {
		t.Fatalf("reservation conflict: %v", err)
	}
	if p, err := st.AllocateRoutePort("edge", "exit"); err != nil || p != port {
		t.Fatal("unstable route")
	}
	if err := st.SetNodeIngress("edge", fmt.Sprintf("edge.example:%d", port), "edge.example"); err == nil {
		t.Fatal("replaced a route")
	}
	old, _ := st.GetNode("edge")
	if old.IngressAddr != address {
		t.Fatal("failed edit changed node")
	}
	if err := st.ValidateDirectPort("edge", port); err == nil {
		t.Fatal("direct allowed to replace a pinned route")
	}
	t.Setenv("ARA_LOCAL_SUB_RU_PORT", strconv.Itoa(port))
	if _, err = st.AllocateRoutePort("edge", "exit"); err == nil {
		t.Fatal("collision on a historical binding accepted")
	}
	if current, ok := st.RoutePortOf("edge", "exit"); !ok || current != port {
		t.Fatal("historical route changed")
	}
}

func TestPortGuardConcurrentAllocation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.db")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	t.Setenv("ARA_LOCAL_SUB_EDGE", "")
	var one, two string
	seen := map[int]string{}
	for i := 0; i <= 24000; i++ {
		id := fmt.Sprintf("node-%d", i)
		p := RoutePortHashBase(id)
		if prev := seen[p]; prev != "" {
			one, two = prev, id
			break
		}
		seen[p] = id
	}
	result := make(chan int, 2)
	for store, id := range map[*Store]string{a: one, b: two} {
		go func() {
			p, err := store.AllocateRoutePort("edge", id)
			if err != nil {
				t.Error(err)
			}
			result <- p
		}()
	}
	if p, q := <-result, <-result; p == 0 || q == 0 || p == q {
		t.Fatal("simultaneous route assignment collision")
	}
}

func TestPortGuardSeparateTransitEndpoints(t *testing.T) {
	st := openFedStore(t)
	t.Setenv("ARA_LOCAL_SUB_EDGE", "edge")
	if _, err := st.AddNodeFull("edge", "RU", "ru", 1, "edge.example:443", "edge.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddNodeFull("exit", "NL", "foreign", 1, "exit.example:8443", "exit.example"); err != nil {
		t.Fatal(err)
	}
	link := Link{EdgeID: "edge", ExitID: "exit"}
	adapter := portguard.Binding{Host: "127.0.0.1", Port: 1171, Use: portguard.Adapter}
	server := portguard.Binding{Host: "192.0.2.10", Port: 443, Use: portguard.Exit}
	if err := st.ValidateTransitPorts(link, adapter, server); err != nil {
		t.Fatal("same port on another host rejected", err)
	}
	server.Port = 8443
	if err := st.ValidateTransitPorts(link, adapter, server); err == nil {
		t.Fatal("Exit overlaps its own client ingress")
	}
	server.UDP = true
	if err := st.ValidateTransitPorts(link, adapter, server); err != nil {
		t.Fatal("UDP transport conflicts with TCP", err)
	}
	adapter.Port = 443
	if err := st.ValidateTransitPorts(link, adapter, server); err == nil {
		t.Fatal("adapter overlaps Edge client ingress")
	}
}

func TestPortGuardControlOriginIsNotLocalBind(t *testing.T) {
	t.Setenv("ARA_LOCAL_SUB_EDGE", "edge")
	t.Setenv("ARA_PUBLIC_URL", "https://control.example:443")
	t.Setenv("ARA_LOCAL_SUB_RU_PORT", "")
	st := openFedStore(t)
	st.SetManagementListen("127.0.0.1:443")
	if _, err := st.AddNodeFull("edge", "RU", "ru", 1, "192.0.2.1:443", "edge.example"); err != nil {
		t.Fatal("distinct addresses conflict", err)
	}
	if err := st.SetNodeIngress("edge", "192.0.2.1:443", "edge.example"); err != nil {
		t.Fatal("self update failed", err)
	}
	if err := st.SetNodeIngress("edge", "127.0.0.1:443", "edge.example"); err == nil {
		t.Fatal("actual admin listen ignored")
	}
}
