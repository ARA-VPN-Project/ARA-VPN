package updateservice

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUpgradeKeepsFailedUnitUntilRecovery(t *testing.T) {
	f := setup(t)
	u := f.add("ara-live-edge.service", "/usr/bin/ara-edge", true)
	udp := u.udp
	u.broken = true
	if err := f.upgradePackage("ara-edge", false); err == nil {
		t.Fatal("failed listener accepted")
	}
	path := f.path(pendingDir + "/ara-edge.json")
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("missing recovery snapshot", err)
	}
	u.stopped = true
	if err := f.resumePostinst("ara-edge", false); err == nil {
		t.Fatal("recovery skipped stopped service")
	}
	u.stopped = false
	if err := f.resumePostinst("ara-edge", true); err == nil {
		t.Fatal("recovery skipped missing listener")
	}
	f.write(filepath.Join(f.proc(u.pid), "net/udp"), udp)
	if err := f.resumePostinst("ara-edge", false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) || len(f.restarts) != 1 {
		t.Fatal("restarted twice or stale pending file", err)
	}
}

func TestRefuseInvalidPendingPlan(t *testing.T) {
	f := setup(t)
	for _, raw := range []string{"{", "{}", `{"units":[{"name":"ara-control.service","binary":"/usr/bin/ara-control"}]}`} {
		f.write(f.path(pendingDir+"/ara-edge.json"), raw)
		if err := f.resumePostinst("ara-edge", true); err == nil {
			t.Fatal("invalid snapshot accepted")
		}
	}
	if err := f.resumePostinst("../x", false); err == nil {
		t.Fatal("unknown package accepted")
	}
}
