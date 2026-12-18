package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"aravpn/internal/accesshub"
)

func TestClientTransportsRealitySite(t *testing.T) {
	s := ingressTestServer(t)
	ingressTestWrite(t, filepath.Join(s.stateDir, accesshub.StatusFile), accesshub.Status{At: time.Now(), State: "idle", TLS: []int{29443}})
	post := func(in ingressRequest, want int) []byte {
		return ingressTestRequest(t, s, ingressTestPath, "POST", ingressTestJSON(t, in), want)
	}
	spec := ingressRequest{Settings: accesshub.Settings{Base: 30543, Reality: true}}
	for _, bad := range []string{"random", "127.0.0.1", "google:443", "https://www.google.com", "custom", "www.microsoft.com"} {
		spec.Settings.RealitySite = bad
		post(spec, 400)
	}
	spec.Settings.RealitySite = "google"
	var plan ingressRequest
	if json.Unmarshal(post(spec, 200), &plan) != nil || plan.Settings != spec.Settings {
		t.Fatal("site lost during planning")
	}
	tamper := plan
	tamper.Settings.RealitySite = "apple"
	post(tamper, 409)
	post(plan, 202)
	b, err := os.ReadFile(filepath.Join(s.stateDir, accesshub.DesiredFile))
	var saved accesshub.Settings
	if err != nil || json.Unmarshal(b, &saved) != nil || saved != spec.Settings {
		t.Fatal("reviewed site not persisted")
	}
}
