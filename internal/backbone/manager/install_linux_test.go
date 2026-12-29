//go:build linux

package manager

import (
	"os"
	"path/filepath"
	"testing"

	"aravpn/internal/backbone"
)

func TestFailedCommitKeepsLastManualRollback(t *testing.T) {
	plan := testPlan(t)
	inst := installation{Pair: plan.Config, Side: backbone.Exit}
	before := backup{Applied: plan.Hash, Previous: &inst}
	for _, existing := range []bool{false, true} {
		dir := t.TempDir()
		active := filepath.Join(dir, "active.json")
		file := filepath.Join(dir, "rollback.json")
		stage := filepath.Join(dir, "candidate.json")
		if existing {
			if err := writeJSON(file, backup{Applied: "earlier"}, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := writeJSON(stage, inst, 0600); err != nil {
			t.Fatal(err)
		}
		// A directory at the destination makes rename fail, including as root.
		if err := os.Mkdir(active, 0700); err != nil {
			t.Fatal(err)
		}
		if err := commitInstallation(dir, stage, inst, before); err == nil {
			t.Fatal("silently accepted a partial commit")
		}
		var previous backup
		if existing {
			if err := readJSON(file, &previous); err != nil || previous.Applied != "earlier" {
				t.Fatal("lost rollback", err)
			}
		} else if _, err := os.Lstat(file); !os.IsNotExist(err) {
			t.Fatal("left a phantom rollback")
		}
		if _, err := os.Stat(stage); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(active); err != nil {
			t.Fatal(err)
		}
		if err := commitInstallation(dir, stage, inst, before); err != nil {
			t.Fatal(err)
		}
		if err := readJSON(file, &previous); err != nil || previous.Applied != plan.Hash {
			t.Fatal("missing fresh rollback", err)
		}
		if _, err := os.Lstat(stage); !os.IsNotExist(err) {
			t.Fatal("candidate survived commit")
		}
	}
}
