package limits

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func checkMonthlyState(t *testing.T, got State, limit, used, open int64) {
	t.Helper()
	remaining := max(limit-used, 0)
	if got.Limit == nil || *got.Limit != limit || got.Used != used || got.OpenReservations != open ||
		got.Remaining == nil || *got.Remaining != remaining || got.Exhausted != (remaining == 0) {
		t.Fatalf("state %+v, want limit %d used %d open %d remaining %d", got, limit, used, open, remaining)
	}
}

func TestRestoreMonthlyColdStart(t *testing.T) {
	dir := t.TempDir()
	start, _, err := DefaultPeriod().Window(testNow)
	if err != nil {
		t.Fatal(err)
	}
	account := ScopeID{AccountID: "a"}
	device := ScopeID{AccountID: "a", DeviceID: "phone"}
	other := ScopeID{AccountID: "b", DeviceID: "phone"}
	// The last transfer was interrupted after only the account checkpoint.
	// A retry must complete the device side without charging the account twice.
	writeRetentionFixture(t, dir,
		Rec{V: JournalVersion, Seq: 1, Scope: account, At: start.Add(-time.Nanosecond), Kind: RecReserve, Bytes: 100, BatchID: "previous"},
		Rec{V: JournalVersion, Seq: 2, Scope: account, At: start, Kind: RecReserve, Bytes: 50, BatchID: "pair"},
		Rec{V: JournalVersion, Seq: 3, Scope: device, At: start, Kind: RecReserve, Bytes: 50, BatchID: "pair"},
		Rec{V: JournalVersion, Seq: 4, Scope: account, At: start, Kind: RecCheckpoint, Bytes: 32, BatchID: "pair"},
		Rec{V: JournalVersion, Seq: 5, Scope: account, At: start, Kind: RecCheckpoint, Bytes: 32, BatchID: "pair"},
		Rec{V: JournalVersion, Seq: 6, Scope: account, At: testNow, Kind: RecAdjust, Bytes: -2, Actor: "operator"},
		Rec{V: JournalVersion, Seq: 7, Scope: other, At: testNow, Kind: RecCheckpoint, Bytes: 8, BatchID: "pair"},
		Rec{V: JournalVersion, Seq: 85, Scope: ScopeID{AccountID: "gone"}, At: start.Add(-time.Second), Kind: RecAdjust, Bytes: 3},
	)
	budgets := map[string]MonthlyBudget{
		"sub":       {AccountID: "a", Limit: p64(70), Devices: []string{"phone", "", "phone", "new"}},
		"alias":     {AccountID: "a", Limit: p64(20), Devices: []string{"phone"}},
		"unrelated": {AccountID: "b", Limit: p64(150), Devices: []string{"phone"}},
	}
	j, ledgers, older, err := RestoreMonthlyLedgers(dir, nil, budgets, testNow)
	if err != nil || !older || len(ledgers) != 3 {
		t.Fatalf("cold start: older=%v ledgers=%d err=%v", older, len(ledgers), err)
	}
	l := ledgers["sub"]
	if l.jr != j || len(l.devices) != 2 || l.devices["phone"] == nil || l.devices["new"] == nil {
		t.Fatal("configured devices were not preloaded once on the same journal")
	}
	checkMonthlyState(t, l.AccountState(testNow), 70, 30, 0)
	checkMonthlyState(t, l.devices["phone"].Snapshot(testNow), 70, 50, 50)
	checkMonthlyState(t, l.devices["new"].Snapshot(testNow), 70, 0, 0)
	checkMonthlyState(t, ledgers["alias"].AccountState(testNow), 20, 30, 0)
	checkMonthlyState(t, ledgers["alias"].devices["phone"].Snapshot(testNow), 20, 50, 50)
	checkMonthlyState(t, ledgers["unrelated"].devices["phone"].Snapshot(testNow), 150, 8, 0)
	for range 2 {
		if err := l.Checkpoint("phone", &ReservationBatch{ID: "pair", Reserved: 50}, 32, testNow); err != nil {
			t.Fatal(err)
		}
	}
	checkMonthlyState(t, l.AccountState(testNow), 70, 30, 0)
	checkMonthlyState(t, l.devices["phone"].Snapshot(testNow), 70, 32, 0)
	records, err := j.Load()
	if err != nil || len(records) != 9 || records[8].Seq != 86 || records[8].Scope != device {
		t.Fatalf("expected one repair after highest sequence of any period or scope: %v, %v", records, err)
	}
}

func TestRestoreMonthlySharedBudgetAcrossRestarts(t *testing.T) {
	dir := t.TempDir()
	budgets := map[string]MonthlyBudget{
		"family": {AccountID: "a", Limit: p64(100), Devices: []string{"phone", "tablet"}},
	}
	restart := func() *QuotaLedger {
		t.Helper()
		_, ledgers, older, err := RestoreMonthlyLedgers(dir, nil, budgets, testNow)
		if err != nil || older {
			t.Fatalf("restart: older=%v err=%v", older, err)
		}
		l := ledgers["family"]
		l.SetDeviceLimit("phone", p64(60))
		return l
	}
	l := restart()
	phone, _, _, err := l.Reserve("phone", 60, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Checkpoint("phone", phone, 55, testNow); err != nil {
		t.Fatal(err)
	}
	l = restart()
	if _, _, _, err := l.Reserve("phone", 6, testNow); err == nil {
		t.Fatal("device quota was not enforced after restart")
	}
	checkMonthlyState(t, l.AccountState(testNow), 100, 55, 0)
	tablet, _, _, err := l.Reserve("tablet", 45, testNow)
	if err != nil {
		t.Fatal(err)
	}
	l = restart()
	checkMonthlyState(t, l.AccountState(testNow), 100, 100, 45)
	checkMonthlyState(t, l.devices["phone"].Snapshot(testNow), 60, 55, 0)
	checkMonthlyState(t, l.devices["tablet"].Snapshot(testNow), 100, 45, 45)
	if _, _, _, err := l.Reserve("phone", 1, testNow); err == nil {
		t.Fatal("a second device exceeded the shared budget")
	}
	if err := l.Checkpoint("tablet", tablet, 15, testNow); err != nil {
		t.Fatal(err)
	}
	l = restart()
	checkMonthlyState(t, l.AccountState(testNow), 100, 70, 0)
	checkMonthlyState(t, l.devices["tablet"].Snapshot(testNow), 100, 15, 0)
}

func TestRestoreMonthlyReloadNewAndReturningScopes(t *testing.T) {
	dir := t.TempDir()
	device := ScopeID{AccountID: "a", DeviceID: "old"}
	writeRetentionFixture(t, dir,
		Rec{V: JournalVersion, Scope: device, At: testNow, Kind: RecAdjust, Bytes: 17},
	)
	// Even when no subscriptions are present at boot, retain the scope index.
	j, _, older, err := RestoreMonthlyLedgers(dir, nil, nil, testNow)
	if err != nil || older {
		t.Fatalf("boot without subscriptions: older=%v err=%v", older, err)
	}
	reload := func(account string, devices ...string) *QuotaLedger {
		t.Helper()
		budgets := map[string]MonthlyBudget{"sub": {AccountID: account, Limit: p64(90), Devices: devices}}
		same, ledgers, _, err := RestoreMonthlyLedgers(dir, j, budgets, testNow)
		if err != nil || same != j || len(ledgers) != 1 || ledgers["sub"].jr != j {
			t.Fatalf("reload did not reuse the original writer: %v", err)
		}
		return ledgers["sub"]
	}
	// Only the device, not its parent account, occurs in the journal.
	checkMonthlyState(t, reload("a", "old").devices["old"].Snapshot(testNow), 90, 17, 0)
	l := reload("a", "new")
	old, err := l.DeviceTracker("old", testNow)
	if err != nil {
		t.Fatal(err)
	}
	checkMonthlyState(t, old.Snapshot(testNow), 90, 17, 0)
	fresh := ScopeID{AccountID: "b", DeviceID: "old"}
	if err := j.replayScopes([]ScopeID{{AccountID: "b"}, fresh}, func(Rec) error {
		t.Fatal("fresh account and device scanned the old journal")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	l = reload("b", "old")
	checkMonthlyState(t, l.devices["old"].Snapshot(testNow), 90, 0, 0)
	if _, _, _, err := l.Reserve("old", 41, testNow); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		l = reload("b")
		checkMonthlyState(t, l.AccountState(testNow), 90, 41, 41)
		returning, err := l.DeviceTracker("old", testNow)
		if err != nil {
			t.Fatal(err)
		}
		checkMonthlyState(t, returning.Snapshot(testNow), 90, 41, 41)
	}
	if _, _, _, err := RestoreMonthlyLedgers(t.TempDir(), j, nil, testNow); err == nil {
		t.Fatal("reload accepted a different state directory")
	}
}

func TestRestoreMonthlyLegacyJournalMigratedOnce(t *testing.T) {
	dir := t.TempDir()
	a := ScopeID{AccountID: "a"}
	original := writeRetentionFixture(t, dir,
		Rec{Seq: 11, Scope: a, At: testNow, Kind: RecReserve, BatchID: "batch", Bytes: 80},
		Rec{Seq: 12, Scope: a, At: testNow, Kind: RecCheckpoint, BatchID: "batch", Bytes: -20},
	)
	budgets := map[string]MonthlyBudget{"sub": {AccountID: "a", Limit: p64(100)}}
	for range 2 {
		j, ledgers, older, err := RestoreMonthlyLedgers(dir, nil, budgets, testNow)
		if err != nil || older {
			t.Fatalf("legacy replay: older=%v err=%v", older, err)
		}
		checkMonthlyState(t, ledgers["sub"].AccountState(testNow), 100, 60, 0)
		backup, err := os.ReadFile(j.path + ".v1.bak")
		if err != nil || !bytes.Equal(backup, original) {
			t.Fatalf("missing or changed migration backup: %v", err)
		}
		records, err := j.Load()
		if err != nil || len(records) != 2 || records[1].V != JournalVersion || records[1].Bytes != 60 {
			t.Fatalf("expected migrated actual usage: %v, %v", records, err)
		}
	}
}

func TestRestoreMonthlyRejectsDamagedTail(t *testing.T) {
	a := ScopeID{AccountID: "a"}
	prefix := Rec{V: JournalVersion, Scope: a, At: testNow, Kind: RecAdjust, Bytes: 7}
	budgets := map[string]MonthlyBudget{"sub": {AccountID: "a", Limit: p64(100)}}
	tails := map[string]string{"torn": "{\"seq\":"}
	for _, v := range []string{"0", "null", "-1", "1", "3", "\"2\""} {
		tails["version_"+v] = "{\"v\":" + v + ",\"at\":\"2026-10-25T00:00:00Z\",\"kind\":\"adjust\",\"bytes\":3}\n"
	}
	for name, rec := range map[string]Rec{
		"mixedLegacy":         {Scope: a, At: testNow, Kind: RecAdjust, Bytes: 2},
		"negativeCheckpoint":  {V: JournalVersion, Scope: a, At: testNow, Kind: RecCheckpoint, Bytes: -3},
		"negativeReservation": {V: JournalVersion, Scope: a, At: testNow, Kind: RecReserve, Bytes: -3},
		"zeroTime":            {V: JournalVersion, Scope: a, Kind: RecAdjust, Bytes: 3},
		"oldUnknownKind":      {V: JournalVersion, Scope: a, At: testNow.AddDate(0, -1, 0), Kind: "invalid"},
		"unrequestedScope":    {V: JournalVersion, Scope: ScopeID{AccountID: "b"}, At: testNow, Kind: RecCheckpoint, Bytes: -1},
	} {
		line, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		tails[name] = string(line) + "\n"
	}
	for name, tail := range tails {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "usage.journal.jsonl")
			original := append(writeRetentionFixture(t, dir, prefix), tail...)
			active, running, _, err := RestoreMonthlyLedgers(dir, nil, budgets, testNow)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, original, 0600); err != nil {
				t.Fatal(err)
			}
			for _, existing := range []*FileJournal{nil, active} {
				j, ledgers, _, err := RestoreMonthlyLedgers(dir, existing, budgets, testNow)
				if err == nil || j != nil || ledgers != nil {
					t.Fatalf("partial state exposed after invalid tail (reload=%v): journal=%v ledgers=%v err=%v", existing != nil, j, ledgers, err)
				}
			}
			checkMonthlyState(t, running["sub"].AccountState(testNow), 100, 7, 0)
			got, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(got, original) {
				t.Fatalf("invalid input was changed: %v", err)
			}
		})
	}
}

func TestInvalidLegacyQuotaLeavesOriginalInPlace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "usage.journal.jsonl")
	input := []byte("{\"kind\":\"reserve\",\"bytes\":-1,\"at\":\"2025-01-03T00:00:00Z\"}\n")
	if err := os.WriteFile(path, input, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := RestoreMonthlyLedgers(dir, nil, nil, time.Now()); err == nil {
		t.Fatal("invalid legacy reserve accepted")
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(input, got) {
		t.Fatal("invalid legacy data replaced", err)
	}
	if _, err := os.Stat(path + ".v1.bak"); !os.IsNotExist(err) {
		t.Fatal("validation must precede migration", err)
	}
}
