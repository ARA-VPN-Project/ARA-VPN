package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	"aravpn/core/transportprofile"
	"aravpn/internal/controlstore"
	"aravpn/internal/service"
)

func TestLocalDirectExistingAccount(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARA_LOCAL_SUB_EDGE", "edge")
	t.Setenv("ARA_LOCAL_SUB_RU_PORT", "30443")
	t.Setenv("ARA_PUBLIC_URL", "")
	svc, err := service.New(service.StateDir{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	if _, err := svc.PanelInit("test"); err != nil {
		t.Fatal(err)
	}
	st, err := svc.OpenControlStore()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, account := range []string{"existing", "other"} {
		if _, err := st.CreateAccount(account, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.AddNodeFull("edge", "RU", "ru", 1, "edge.example:29443", "edge.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddNodeFull("remote", "NL", "foreign", 2, "remote.example:29444", "remote.example"); err != nil {
		t.Fatal(err)
	}
	type result struct {
		Subscription controlstore.Subscription          `json:"subscription"`
		Profiles     []controlstore.SubscriptionProfile `json:"profiles"`
		Warnings     []directPortWarning                `json:"route_warnings"`
	}
	call := func(ok bool, args ...string) result {
		t.Helper()
		out := catalogOutput(t, ok, append([]string{"--state-dir", dir, "subscription"}, args...)...)
		var e struct{ Data result }
		if err := json.Unmarshal([]byte(out), &e); err != nil {
			t.Fatal(err)
		}
		return e.Data
	}
	show := func(id string) result { return call(true, "show", "--id", id) }
	// The prior CLI used the generic resolver, which intentionally still
	// uses a node's own ingress outside a configured local deployment.
	old, _, err := svc.SubscriptionCreate("other", "legacy", nil, 0, []service.SubscriptionInput{{Kind: "direct", NodeID: "edge"}})
	if err != nil {
		t.Fatal(err)
	}
	legacy := show(old.ID)
	if len(legacy.Profiles) != 1 || legacy.Profiles[0].RoutePort != 0 || len(legacy.Warnings) != 1 || legacy.Warnings[0].Code != "LOCAL_DIRECT_PORT_MISMATCH" || legacy.Warnings[0].ConfiguredPort != 30443 {
		t.Fatal("legacy default-port direct was not identified")
	}
	checkPorts := func(r result, want ...int) {
		t.Helper()
		view, err := svc.SubscriptionCatalogViewPerSNI(&r.Subscription, r.Profiles, "11111111-1111-4111-8111-111111111111", "")
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(view)
		if err != nil {
			t.Fatal(err)
		}
		var catalog struct {
			Profiles []struct {
				Config struct {
					Outbounds []struct {
						Port int `json:"server_port"`
					} `json:"outbounds"`
				} `json:"client_config"`
			} `json:"profiles"`
		}
		if json.Unmarshal(b, &catalog) != nil || len(catalog.Profiles) != len(want) {
			t.Fatal("invalid catalog size")
		}
		for i, p := range catalog.Profiles {
			if len(p.Config.Outbounds) == 0 || p.Config.Outbounds[0].Port != want[i] {
				t.Errorf("incorrect published port for variant %d", i)
			}
		}
	}
	created := call(true, "create", "--account", "existing", "--profile", "direct:edge/both", "--max-devices", "2", "--limit-bytes", "12345", "--ttl-seconds", "900")
	r := show(created.Subscription.ID)
	if len(r.Profiles) != 1 || r.Profiles[0].RoutePort != 30443 || r.Profiles[0].IngressAddr != "edge.example:29443" || profileRouteAddress(r.Profiles[0]) != "edge.example:30443" || len(r.Warnings) != 0 {
		t.Fatal("local direct did not use its dedicated port")
	}
	if sub := r.Subscription; sub.PrimaryDeviceID != "" || sub.ExpiresAt == nil || sub.MaxDevices == nil || *sub.MaxDevices != 2 || sub.LimitsBytes == nil || *sub.LimitsBytes != 12345 {
		t.Fatal("create changed device, TTL or quota semantics")
	}
	checkPorts(r, 30443, 30443)
	mixed := show(call(true, "create", "--account", "existing", "--profile", "direct:remote", "--profile", "direct:edge").Subscription.ID)
	if len(mixed.Profiles) != 2 || mixed.Profiles[0].RoutePort != 0 || mixed.Profiles[1].RoutePort != 30443 || len(mixed.Warnings) != 0 {
		t.Fatal("mixed direct routes changed")
	}
	checkPorts(mixed, 29444, 30443)
	policy := show(call(true, "create", "--account", "existing", "--profile", "policy:edge", "--profile", "direct:edge").Subscription.ID)
	checkPorts(policy, 29443, 30443)
	call(false, "create", "--account", "absent", "--profile", "direct:edge")
	reserved, err := st.AllocateRoutePort("edge", "remote")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"0", "-1", "bad", "65536", "29443", strconv.Itoa(reserved), ""} {
		t.Setenv("ARA_LOCAL_SUB_RU_PORT", bad)
		call(false, "create", "--account", "existing", "--profile", "direct:edge")
	}
	remote := show(call(true, "create", "--account", "existing", "--profile", "direct:remote").Subscription.ID)
	if len(remote.Warnings) != 0 {
		t.Fatal("remote direct flagged as local")
	}
	checkPorts(remote, 29444)
	if d, err := st.ListDevices(); err != nil || len(d) != 0 {
		t.Fatal("create provisioned a device", err)
	}
	if subs, err := st.ListSubscriptions(); err != nil || len(subs) != 5 {
		t.Fatal("failed create left a subscription behind", err)
	}
	t.Setenv("ARA_LOCAL_SUB_RU_PORT", "30443")
	// Provision and explicit profile replacement keep the same listener.
	provisioned := call(true, "provision", "--account", "provisioned", "--name", "Demo", "--profile", "direct:edge")
	checkPorts(show(provisioned.Subscription.ID), 30443)
	call(true, "set-profiles", "--id", created.Subscription.ID, "--profile", "direct:edge")
	// An omitted transport preserves the existing TCP + WS preference.
	checkPorts(show(created.Subscription.ID), 30443, 30443)
	// Only the dedicated listener is mapped. The policy listener must
	// never be used to approve or publish the REALITY variant.
	call(false, "create", "--account", "existing", "--profile", "direct:edge/reality")
	_, pub, shortID, err := transportprofile.NewRealityIdentity()
	if err != nil {
		t.Fatal(err)
	}
	public, err := json.Marshal(service.RealityPublic{ServerName: "bridge.example", PublicKey: pub, ShortID: shortID, Ports: map[int]int{30443: 31443}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "reality-public.json"), public, 0600); err != nil {
		t.Fatal(err)
	}
	checkPorts(show(call(true, "create", "--account", "existing", "--profile", "direct:edge/all").Subscription.ID), 30443, 30443, 31443)
	checkPorts(show(call(true, "create", "--account", "existing", "--profile", "direct:edge/reality", "--profile", "direct:remote").Subscription.ID), 31443, 29444)
	if !reflect.DeepEqual(legacy, show(old.ID)) {
		t.Fatal("another user's old grant was modified")
	}
	t.Setenv("ARA_LOCAL_SUB_EDGE", "")
	if len(show(old.ID).Warnings) != 0 {
		t.Fatal("unconfigured local ingress should not imply a mismatch")
	}
}
