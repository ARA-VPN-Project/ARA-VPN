package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"aravpn/internal/updateservice"
)

func TestUpdateRecoveryUsesOnlyCurrentServicePlan(t *testing.T) {
	svc := updTestService(t)
	j, err := openUpdateJournal(svc)
	if err != nil {
		t.Fatal(err)
	}
	candidate := filepath.Join(svc.State.Root, "updates", "candidate.deb")
	if err := os.WriteFile(candidate, []byte("current"), 0600); err != nil {
		t.Fatal(err)
	}
	hash, err := fileSHA256(candidate)
	if err != nil {
		t.Fatal(err)
	}
	// The second transaction crashed after writing install-start. Its
	// explicit empty active set must survive the round trip, and the previous
	// transaction's dpkg success must not suppress a retry.
	for _, e := range []updateJournalEntry{
		{Step: "install-start", Identity: "previous"},
		{Step: "dpkg-install", Identity: "previous"},
		{Step: "commit", Identity: "previous"},
		{Step: "install-start", Identity: hash, Services: &updateservice.Plan{Units: []updateservice.Unit{}}},
	} {
		e.Component, e.OK, e.V = "ara-engine", true, 1
		if err := journalAppend(j, e); err != nil {
			t.Fatal(err)
		}
	}
	var calls []string
	_, err = updateRecoverWorkflow(svc, func(name string, args ...string) (string, error) {
		calls = append(calls, name)
		switch {
		case name == "dpkg" && slices.Equal(args, []string{"--install", candidate}):
			return "", nil
		case name == "dpkg-query" && args[len(args)-1] == "ara-engine":
			return "installed\n", nil
		}
		t.Fatalf("unexpected recovery action %s %v", name, args)
		return "", nil
	})
	if err != nil || !slices.Equal(calls, []string{"dpkg", "dpkg-query"}) {
		t.Fatalf("calls=%v err=%v", calls, err)
	}
	if got, err := fileSHA256(lkgPath(svc, "ara-engine")); err != nil || got != hash {
		t.Fatalf("wrong retained package %q, err=%v", got, err)
	}
	if result, err := replayJournal(svc); err != nil || result.Open != nil || result.Corrupt {
		t.Fatalf("journal left open: %+v %v", result, err)
	}
}

func TestUpdateRecoveryRejectsForeignServicePlanBeforeDPKG(t *testing.T) {
	svc := updTestService(t)
	j, err := openUpdateJournal(svc)
	if err != nil {
		t.Fatal(err)
	}
	plan := &updateservice.Plan{Units: []updateservice.Unit{{Name: "ara-live-edge.service", Binary: "/usr/bin/ara-edge"}}}
	if err := journalAppend(j, updateJournalEntry{Step: "install-start", Component: "ara-engine", Identity: "test", OK: true, Services: plan}); err != nil {
		t.Fatal(err)
	}
	_, err = updateRecoverWorkflow(svc, func(name string, args ...string) (string, error) {
		t.Fatalf("unexpected action %s %v", name, args)
		return "", nil
	})
	if err == nil || !strings.Contains(err.Error(), "JOURNAL_CORRUPT") {
		t.Fatalf("foreign plan error: %v", err)
	}
}

func TestUpdatePendingConfigurationOnlyUnfinishedPackages(t *testing.T) {
	state := map[string]string{"ara": "installed", "ara-control": "half-configured", "ara-engine": "triggers-pending", "ara-edge": "unpacked"}
	run := func(name string, args ...string) (string, error) {
		status, ok := state[args[len(args)-1]]
		if name != "dpkg-query" || !ok {
			t.Fatalf("unexpected query %s %v", name, args)
		}
		return status, nil
	}
	got, err := pendingConfiguration([]string{"ara", "ara-engine", "ara-control", "ara-edge"}, run, false)
	if err != nil || !slices.Equal(got, []string{"ara-control", "ara-edge"}) {
		t.Fatalf("got %v, err=%v", got, err)
	}
	if _, err := pendingConfiguration([]string{"foreign"}, run, false); err == nil {
		t.Fatal("foreign package accepted")
	}
	state["ara"] = "half-installed"
	if _, err := pendingConfiguration([]string{"ara"}, run, false); err == nil {
		t.Fatal("incomplete unpack accepted")
	}
}

func TestUpdateRecoveryRequiresVerifiedSinglePackage(t *testing.T) {
	for _, stage := range []string{"before-install", "installed", "during-recovery"} {
		for _, damage := range []string{"missing", "changed"} {
			t.Run(stage+"/"+damage, func(t *testing.T) {
				svc := updTestService(t)
				j, err := openUpdateJournal(svc)
				if err != nil {
					t.Fatal(err)
				}
				target := filepath.Join(svc.State.Root, "updates", "candidate.deb")
				write := func(data string) {
					t.Helper()
					if err := os.WriteFile(target, []byte(data), 0600); err != nil {
						t.Fatal(err)
					}
				}
				write("verified")
				hash, err := fileSHA256(target)
				if err != nil {
					t.Fatal(err)
				}
				e := updateJournalEntry{Step: "install-start", Identity: hash, Component: "ara-engine", Services: &updateservice.Plan{}, OK: true, V: 1}
				if err := journalAppend(j, e); err != nil {
					t.Fatal(err)
				}
				if stage != "before-install" {
					e.Step, e.Services = "dpkg-install", nil
					if err := journalAppend(j, e); err != nil {
						t.Fatal(err)
					}
				}
				invalidate := func() {
					if damage == "missing" {
						if err := os.Remove(target); err != nil {
							t.Fatal(err)
						}
					} else {
						write("replaced")
					}
				}
				if stage != "during-recovery" {
					invalidate()
				}
				_, err = updateRecoverWorkflow(svc, func(name string, args ...string) (string, error) {
					if stage != "during-recovery" || name != "dpkg-query" {
						t.Fatalf("unexpected action %s %v", name, args)
					}
					invalidate()
					return "installed", nil
				})
				if err == nil || !strings.Contains(err.Error(), "RECOVER_INCOMPLETE") {
					t.Fatalf("unverified candidate accepted: %v", err)
				}
				if r, err := replayJournal(svc); err != nil || r.Corrupt || r.Open == nil || r.Phase != "install" {
					t.Fatalf("failed recovery did not remain open: %+v %v", r, err)
				}
				if _, err := os.Stat(lkgPath(svc, "ara-engine")); !os.IsNotExist(err) {
					t.Fatalf("unexpected retained package: %v", err)
				}
				write("verified")
				if _, err := updateRecoverWorkflow(svc, func(name string, args ...string) (string, error) {
					if name == "dpkg-query" {
						return "installed", nil
					}
					if stage == "before-install" && name == "dpkg" && slices.Equal(args, []string{"--install", target}) {
						return "", nil
					}
					t.Fatalf("unexpected retry %s %v", name, args)
					return "", nil
				}); err != nil {
					t.Fatal("retry with restored candidate failed", err)
				}
			})
		}
	}
}

func TestUpdateRecoveryIgnoresOldNoRollbackMarker(t *testing.T) {
	svc := updTestService(t)
	j, err := openUpdateJournal(svc)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []updateJournalEntry{
		{Step: "install-start", Identity: "candidate", OK: true},
		{Step: "dpkg-install", Identity: "candidate", OK: true},
		{Step: "rollback", Identity: "candidate", OK: false, Outcome: "known-fail", Detail: "no previous package retained (first install)"},
	} {
		e.Component, e.V = "ara-engine", 1
		if err := journalAppend(j, e); err != nil {
			t.Fatal(err)
		}
	}
	if r, err := replayJournal(svc); err != nil || r.Open == nil || r.Phase != "install" || !installResultOK(r) {
		t.Fatalf("incorrect legacy recovery phase: %+v %v", r, err)
	}
}
