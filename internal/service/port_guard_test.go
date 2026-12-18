package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aravpn/core/transportprofile"
)

func TestPortGuardTransitStageBeforeWrites(t *testing.T) {
	svc := transitTestService(t)
	st, err := svc.OpenControlStore()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	link := mustLink(t, st, "edge-ru", "foreign-a")
	if err := st.SetNodeIngress(link.ExitID, "exit.example:8443", "exit.example"); err != nil {
		t.Fatal(err)
	}
	p, h, err := svc.TransitPlanAddProfile(TransitProfileInput{NodeID: link.ExitID, Protocol: "trojan", Security: "tls", TLS: tlsParams(), GenerateSecret: true}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r, err := svc.TransitApply(p.ID, h)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "stage")
	_, err = svc.TransitStageAlternatives(link.ID, []string{r.Summary["profile"]}, transportprofile.Endpoint{Host: "192.0.2.1", Port: 8443}, "127.0.0.1", 1171, "/test/cert", "/test/key", out)
	if err == nil || !strings.Contains(err.Error(), "PORT_CONFLICT") {
		t.Fatal("overlap reached renderer", err)
	}
	if _, err = os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("conflict wrote a staging directory")
	}
}
