package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"aravpn/core/limits"
)

// Exercise the actual Edge wiring, including the first connection after
// startup. No timing threshold or system cache assumptions are needed.
func TestEdgePreloadsMonthlyDevicesAndReusesJournal(t *testing.T) {
	dir := t.TempDir()
	config := func(n int) *edgeConfig {
		cfg := edgeTestConfig(t)
		cfg.StateDir = dir
		cfg.DeviceUUID = ""
		for i := 1; i <= n; i++ {
			key := fmt.Sprintf("sub%d", i)
			limit := int64(1000 + i)
			d := deviceAuth{UUID: fmt.Sprintf("aaaaaaaa-bbbb-cccc-dddd-%012x", i), DeviceID: key, QuotaBytes: &limit}
			cfg.Subscriptions = append(cfg.Subscriptions, subContext{SubscriptionID: key, AccountID: key, Devices: []deviceAuth{d}})
		}
		if err := cfg.normalizeSubscriptionContexts(); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	start := func() *edgeDatapath {
		dp, err := newDatapath(config(7))
		if err != nil {
			t.Fatal(err)
		}
		dp.finishJournalStartup(time.Now())
		return dp
	}
	now := time.Now()
	seed := start()
	for i := 1; i <= 7; i++ {
		id := fmt.Sprintf("sub%d", i)
		ledger := seed.ledgers[id].(*limits.QuotaLedger)
		batch, _, _, err := ledger.Reserve(id, 100, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := ledger.Checkpoint(id, batch, int64(i), now); err != nil {
			t.Fatal(err)
		}
	}
	dp := start()
	// Make a lazy device replay observable: it would see an empty journal.
	path := filepath.Join(dir, "usage.journal.jsonl")
	if err := os.Rename(path, path+".offline"); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 7; i++ {
		id := fmt.Sprintf("sub%d", i)
		ledger := dp.ledgers[id].(*limits.QuotaLedger)
		tracker, err := ledger.DeviceTracker(id, now)
		if err != nil {
			t.Fatal(err)
		}
		state := tracker.Snapshot(now)
		if state.Used != int64(i) || ledger.AccountState(now).Used != state.Used || state.Limit == nil || *state.Limit != int64(1000+i) {
			t.Fatalf("incorrect replay %s: %+v", id, state)
		}
	}
	if err := os.Rename(path+".offline", path); err != nil {
		t.Fatal(err)
	}
	j, first := dp.journal, dp.ledgers["sub1"]
	if err := dp.reloadConfig(config(8)); err != nil {
		t.Fatal(err)
	}
	if dp.journal != j || dp.ledgers["sub1"] != first || dp.ledgers["sub8"] == nil {
		t.Fatal("reload lost an existing ledger or its writer")
	}
	for _, id := range []string{"sub8", "sub1"} {
		ledger := dp.ledgers[id].(*limits.QuotaLedger)
		batch, _, _, err := ledger.Reserve(id, 100, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := ledger.Checkpoint(id, batch, 56, now); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := j.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 36 {
		t.Fatalf("expected 36 records, got %d", len(rows))
	}
	for i, r := range rows {
		if r.Seq != uint64(i) {
			t.Fatalf("sequence %d after appending through two ledgers, want %d", r.Seq, i)
		}
	}
}
