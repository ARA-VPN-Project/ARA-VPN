package main

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"aravpn/internal/accesshub"
)

func gatewayFixture(t *testing.T) *gateway {
	t.Helper()
	c := &edgeConfig{
		StateDir: t.TempDir(), AccessListen: ":443",
		Routes:  []routeListen{{Listen: "0.0.0.0:8443", ExitID: "test"}},
		TLSCert: "/test/cert.pem", TLSKey: "/test/key.pem",
	}
	return &gateway{dp: &edgeDatapath{cfg: c}, dir: t.TempDir(), bin: filepath.Join(t.TempDir(), "missing"), sni: "edge.example"}
}

func TestGatewayLocalBind(t *testing.T) {
	interfaces := []net.Addr{&net.IPNet{IP: net.ParseIP("192.0.2.5")}, &net.IPNet{IP: net.ParseIP("2001:db8::5")}, &net.IPNet{IP: net.ParseIP("127.0.0.1")}}
	for _, raw := range []string{"", "localhost", "[::1]", "::", "0.0.0.0", "ff02::1", "2001:db8::5%en0", "192.0.2.6"} {
		if gatewayLocalIP(raw, interfaces).IsValid() {
			t.Fatalf("invalid or unassigned address accepted %q", raw)
		}
	}
	g := gatewayFixture(t)
	for _, ip := range []string{"192.0.2.5", "2001:db8::5", "127.0.0.1"} {
		g.bindIP = gatewayLocalIP(ip, interfaces)
		if g.listenerIP("") != ip || g.listenerIP("127.0.0.2") != "127.0.0.2" {
			t.Fatal("wrong listener selection")
		}
	}
	if g.listenerIP("::") != "" {
		t.Fatal("crossed IP families")
	}
	g.bindIP = gatewayLocalIP("2001:db8::5", interfaces)
	if g.listenerIP("::") != "2001:db8::5" || g.listenerIP("0.0.0.0") != "" {
		t.Fatal("wrong IPv6 wildcard")
	}
}

func TestGatewayWildcardRender(t *testing.T) {
	g := gatewayFixture(t)
	cfg := g.dp.configSnapshot()
	enabled := accesshub.Settings{Base: 30443, AnyTLS: true, Hysteria2: true}
	if _, _, _, err := g.build(cfg, enabled); err == nil {
		t.Fatal("accepted wildcard without explicit local IP")
	}
	g.bindIP = netip.MustParseAddr("192.0.2.5")
	st, body, _, err := g.build(cfg, enabled)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(st.TLS, []int{443, 8443}) || st.AnyTLS[443] != 30444 || st.AnyTLS[8443] != 30446 {
		t.Fatal("unexpected listener mapping")
	}
	var config struct {
		Inbounds []struct {
			Listen string `json:"listen"`
		} `json:"inbounds"`
		Outbounds []struct {
			Server string `json:"server"`
			Port   int    `json:"server_port"`
		} `json:"outbounds"`
	}
	if json.Unmarshal(body, &config) != nil || len(config.Inbounds) != 4 || len(config.Outbounds) != 2 {
		t.Fatal("unexpected adapters")
	}
	for _, in := range config.Inbounds {
		if in.Listen != "192.0.2.5" {
			t.Fatal("adapter bound unexpected IP")
		}
	}
	for i, out := range config.Outbounds {
		if out.Server != "192.0.2.5" || out.Port != st.TLS[i] {
			t.Fatal("return hop did not target exact matching TLS listener")
		}
	}
	cfg.Routes[0].Listen = "0.0.0.0:443"
	if gatewayTLSPorts(cfg) != nil {
		t.Fatal("ambiguous listener port accepted")
	}
}

func TestGatewayFirstFailureAndRepair(t *testing.T) {
	g := gatewayFixture(t)
	path := filepath.Join(g.dir, accesshub.DesiredFile)
	for _, bad := range []string{`{"base":0}`, `{`, `{"base":30443,"anytls":true}`} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		g.reconcile(context.Background())
		status := accesshub.ReadStatus(g.dir)
		if status.State != "invalid" || !slices.Equal(status.TLS, []int{443, 8443}) || status.Trojan || len(status.AnyTLS) > 0 {
			t.Fatal("first failure must still allow a correction plan on TLS ports")
		}
	}
	if err := os.WriteFile(path, []byte(`{"base":30443,"trojan":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	g.reconcile(context.Background())
	st := accesshub.ReadStatus(g.dir)
	if st.State != "idle" || !st.Trojan || !g.dp.hubTrojan.Load() || !g.retryAfter.IsZero() {
		t.Fatal("repair delayed or status incorrect")
	}
}

func TestGatewayFailedCheckBackoff(t *testing.T) {
	g := gatewayFixture(t)
	g.bindIP = netip.MustParseAddr("192.0.2.5")
	path := filepath.Join(g.dir, accesshub.DesiredFile)
	if err := os.WriteFile(path, []byte(`{"base":30443,"anytls":true,"trojan":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	// A nonexistent check executable fails before starting a process.
	g.reconcile(context.Background())
	retry := g.retryAfter
	if g.failure != "check_failed" || time.Until(retry) < 25*time.Second {
		t.Fatal("missing failed-check backoff")
	}
	if err := os.Remove(filepath.Join(g.dir, accesshub.StatusFile)); err != nil {
		t.Fatal(err)
	}
	g.reconcile(context.Background())
	st := accesshub.ReadStatus(g.dir)
	if !g.retryAfter.Equal(retry) || st.State != "check_failed" || st.Trojan || g.dp.hubTrojan.Load() || len(st.AnyTLS) != 0 || len(st.TLS) != 2 {
		t.Fatal("backoff must refresh status without enabling rejected settings")
	}
	g.retryAfter = time.Now().Add(-time.Second)
	g.reconcile(context.Background())
	if time.Until(g.retryAfter) < 25*time.Second {
		t.Fatal("expired backoff did not retry")
	}
	if err := os.WriteFile(path, []byte(`{"base":30443}`), 0600); err != nil {
		t.Fatal(err)
	}
	g.reconcile(context.Background())
	if accesshub.ReadStatus(g.dir).State != "idle" {
		t.Fatal("failed to apply a changed configuration during backoff")
	}
}

func TestGatewayAutostartHonorsSavedPlans(t *testing.T) {
	g := gatewayFixture(t)
	g.auto = true
	all := g.initialSettings(true)
	if !all.Valid() || !all.Trojan || !all.AnyTLS || !all.Hysteria2 || !all.Reality || all.RealitySite != "" {
		t.Fatalf("invalid automatic defaults: %+v", all)
	}
	if g.initialSettings(false) != (accesshub.Settings{Base: 30443}) {
		t.Fatal("overrode saved settings")
	}
	g.auto = false
	if g.initialSettings(true) != (accesshub.Settings{Base: 30443}) {
		t.Fatal("manual mode changed")
	}
}
func TestGatewayAutoBindAndLocalState(t *testing.T) {
	iface := func(ip string) net.Addr { return &net.IPNet{IP: net.ParseIP(ip)} }
	ips := []net.Addr{iface("127.0.0.1"), iface("192.168.1.1"), iface("8.8.8.8")}
	if got := gatewayAutoIP("0.0.0.0:443", ips); got.String() != "8.8.8.8" {
		t.Fatalf("address %s", got)
	}
	if gatewayAutoIP("0.0.0.0:443", append(ips, iface("1.1.1.1"))).IsValid() {
		t.Fatal("ambiguous address")
	}
	if gatewayAutoIP("[::]:443", ips).IsValid() {
		t.Fatal("wrong address family")
	}
	dir := t.TempDir()
	db := filepath.Join(dir, "control.db")
	if err := os.WriteFile(db, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	c := &edgeConfig{LocalPanel: &localPanelSource{Database: db, EdgeID: "test", Owner: "local"}}
	g := gateway{}
	g.localDefaults(c, true, "1")
	if g.dir != "" || g.auto {
		t.Fatal("overrode explicit disable")
	}
	g.localDefaults(c, false, "")
	if g.dir != dir || g.auto || g.bin != "/usr/lib/ara/sing-box" {
		t.Fatal("must discover control but require trusted TLS for automatic setup")
	}
}

func TestGatewaySlowStartReadsAfterUnlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pending.json")
	bin := filepath.Join(dir, "delayed-reader")
	script := "#!/bin/sh\nset -eu\nwhile [ -f pending.json ]; do sleep 0.02; done\ncat > received\n"
	if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	const body = "{\"inbounds\":[]}"
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	g := gateway{bin: bin}
	if err := g.start(path); err != nil {
		t.Fatal(err)
	}
	defer g.stop()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-g.wait:
		g.process = nil
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("delayed reader did not finish")
	}
	if b, err := os.ReadFile(filepath.Join(dir, "received")); err != nil || string(b) != body {
		t.Fatal("child did not receive complete configuration after unlink")
	}
}
