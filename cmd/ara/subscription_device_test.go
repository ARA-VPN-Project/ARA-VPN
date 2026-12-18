package main

import (
	"encoding/json"
	"strings"
	"testing"

	"aravpn/internal/service"
)

func TestDeviceLinkCLIViewAndRotate(t *testing.T) {
	t.Setenv("ARA_PUBLIC_URL", "https://control.example")
	dir := t.TempDir()
	svc, err := service.New(service.StateDir{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	ident, err := svc.PanelInit("demo")
	if err != nil {
		t.Fatal(err)
	}
	store, err := svc.OpenControlStore()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	sub, _, err := store.ProvisionLocalSubscription("demo", "family", ident.PanelID, nil, 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		ID  string `json:"device_id"`
		URL string `json:"url"`
	}
	runDevice := func(command string, args ...string) result {
		t.Helper()
		var output struct{ Data result }
		flags := []string{"--state-dir", dir, "subscription", command, "--id", sub.ID}
		raw := catalogOutput(t, true, append(flags, args...)...)
		if json.Unmarshal([]byte(raw), &output) != nil || output.Data.URL == "" || output.Data.ID == "" {
			t.Fatal("missing device link")
		}
		return output.Data
	}
	added := runDevice("device-add", "--name", "phone")
	viewed := runDevice("device-link", "--device", added.ID)
	if added != viewed {
		t.Fatal("CLI preview rotated URL")
	}
	rotated := runDevice("device-link", "--device", added.ID, "--rotate")
	if rotated == added || rotated != runDevice("device-link", "--device", added.ID) {
		t.Fatal("CLI reissue not persisted")
	}
	old, err := store.IssueSubscriptionDeviceLink(sub.ID, ident.PanelID, added.ID)
	if err != nil {
		t.Fatal(err)
	}
	response := catalogOutput(t, false, "--state-dir", dir, "subscription", "device-link", "--id", sub.ID, "--device", added.ID)
	if !strings.Contains(response, "requires_rotation") || !strings.Contains(response, "--rotate") || strings.Contains(response, old) {
		t.Fatal("unsafe legacy URL response")
	}
	if _, _, err = store.FindSubscriptionDeviceLink(old); err != nil {
		t.Fatal("legacy preview disabled an existing URL")
	}
}
