package limits

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Opt-in regression reproducing a journal larger than a small server's RAM
// budget. Run the compiled Linux test with GOMEMLIMIT=64MiB and /usr/bin/time.
func TestLargeJournalStreamingReplay(t *testing.T) {
	megabytes, _ := strconv.Atoi(os.Getenv("ARA_JOURNAL_STRESS_MIB"))
	if megabytes <= 0 {
		t.Skip("set ARA_JOURNAL_STRESS_MIB for the large-file acceptance check")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "usage.journal.jsonl")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(f)
	now := time.Now().UTC()
	record := Rec{V: 2, Kind: RecAdjust, Scope: ScopeID{AccountID: "large"}, Bytes: 1, Actor: strings.Repeat("x", 2048), At: now}
	var count int64
	var written int64
	for written < int64(megabytes)<<20 {
		record.Seq = uint64(count)
		line, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		n, err := w.Write(append(line, '\n'))
		if err != nil {
			t.Fatal(err)
		}
		written += int64(n)
		count++
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	j, err := OpenFileJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	limit := count + 1
	tracker, err := NewQuotaTracker(record.Scope, QuotaConfig{TotalBytes: &limit, Period: DefaultPeriod()}, j, now)
	if err != nil {
		t.Fatal(err)
	}
	if got := tracker.Snapshot(now).Used; got != count {
		t.Fatalf("replayed %d, expected %d", got, count)
	}
	t.Logf("streamed %d bytes, exact usage %d", written, count)
	current, err := MaintainMonthlyJournal(dir, now)
	if err != nil || current.ArchivedRecords != 0 || current.ActiveBytes != written || (written >= 32<<20 && current.RetainedRecords != count) {
		t.Fatalf("current-month journal: %+v %v", current, err)
	}
	t.Logf("kept current journal unchanged, active bytes %d", current.ActiveBytes)
	archived, err := MaintainMonthlyJournal(dir, now.AddDate(0, 1, 0))
	if err != nil || archived.ArchivedRecords != count || archived.ActiveBytes > 4096 {
		t.Fatalf("large-file archival: %+v %v", archived, err)
	}
	t.Logf("archived %d records; active journal %d bytes", archived.ArchivedRecords, archived.ActiveBytes)
}

func TestMonthlyRetentionAndConcurrentWriterLoseNoCurrentUsage(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC)
	scope := ScopeID{AccountID: "concurrent"}
	writeRetentionFixture(t, dir,
		Rec{V: 2, Seq: 1, Scope: scope, Kind: RecAdjust, Bytes: 999, At: now.Add(-48 * time.Hour)},
		Rec{V: 2, Seq: 2, Scope: scope, Kind: RecAdjust, Bytes: 1, At: now})
	j, err := OpenFileJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 100; i++ {
			if err := j.Append(Rec{Scope: scope, Kind: RecAdjust, Bytes: 1, At: now}); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	if _, err := maintainMonthlyJournal(dir, now, 0); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenFileJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	limit := int64(1000)
	tracker, err := NewQuotaTracker(scope, QuotaConfig{TotalBytes: &limit, Period: DefaultPeriod()}, reopened, now)
	if err != nil {
		t.Fatal(err)
	}
	if got := tracker.Snapshot(now).Used; got != 101 {
		t.Fatalf("lost or repeated concurrent writes: %d", got)
	}
}

func writeRetentionFixture(t *testing.T, dir string, records ...Rec) []byte {
	t.Helper()
	var data bytes.Buffer
	for _, record := range records {
		if err := json.NewEncoder(&data).Encode(record); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "usage.journal.jsonl"), data.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

func TestMonthlyRetentionPreservesQuotaReplayAndVerifiedOriginal(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC)
	scope := ScopeID{AccountID: "example", DeviceID: "one"}
	old := Rec{V: 2, Seq: 1, Scope: scope, Kind: RecAdjust, Bytes: 700, At: now.Add(-48 * time.Hour)}
	reserve := Rec{V: 2, Seq: 2, Scope: scope, Kind: RecReserve, Bytes: 100, BatchID: "one", At: now.Add(-time.Minute)}
	checkpoint := Rec{V: 2, Seq: 3, Scope: scope, Kind: RecCheckpoint, Bytes: 60, BatchID: "one", At: now}
	open := Rec{V: 2, Seq: 4, Scope: scope, Kind: RecReserve, Bytes: 25, BatchID: "in-flight", At: now}
	original := writeRetentionFixture(t, dir, old, reserve, checkpoint, open)
	limit := int64(1000)
	journal, err := OpenFileJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	tracker, err := NewQuotaTracker(scope, QuotaConfig{TotalBytes: &limit, Period: DefaultPeriod()}, journal, now)
	if err != nil {
		t.Fatal(err)
	}
	before := tracker.Snapshot(now)
	result, err := maintainMonthlyJournal(dir, now, 0)
	if err != nil || result.ArchivedRecords != 1 || result.RetainedRecords != 3 {
		t.Fatalf("%+v %v", result, err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "journal-archives", "*.jsonl.gz"))
	if err != nil || len(files) != 1 {
		t.Fatalf("archives=%v err=%v", files, err)
	}
	f, err := os.Open(files[0])
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	backup, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(backup, original) {
		t.Fatal("backup differs from full original", err)
	}
	reopened, err := OpenFileJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := NewQuotaTracker(scope, QuotaConfig{TotalBytes: &limit, Period: DefaultPeriod()}, reopened, now)
	if err != nil {
		t.Fatal(err)
	}
	after := replayed.Snapshot(now)
	if before.Used != after.Used || before.OpenReservations != after.OpenReservations || *before.Remaining != *after.Remaining || after.Used != 85 || after.OpenReservations != 25 {
		t.Fatalf("quota changed: before=%+v after=%+v", before, after)
	}
	// The already-open writer follows the replacement rather than an unlinked inode.
	if err := tracker.Adjust(3, "operator", now); err != nil {
		t.Fatal(err)
	}
	records, err := reopened.Load()
	if err != nil || len(records) != 4 || records[3].Bytes != 3 || records[3].Seq != 5 {
		t.Fatalf("writer lost after rename: %v %v", records, err)
	}
	if again, err := maintainMonthlyJournal(dir, now, 0); err != nil || again.ArchivedRecords != 0 {
		t.Fatalf("repeat: %+v %v", again, err)
	}
}

func TestMonthlyRetentionPreservesIdleSequenceFloor(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	old := Rec{V: 2, Seq: 999, Kind: RecAdjust, At: now.Add(-time.Hour)}
	writeRetentionFixture(t, dir, old)
	if _, err := maintainMonthlyJournal(dir, now, 0); err != nil {
		t.Fatal(err)
	}
	j, err := OpenFileJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Append(Rec{Kind: RecAdjust, At: now}); err != nil {
		t.Fatal(err)
	}
	records, err := j.Load()
	if err != nil || len(records) != 2 || records[1].Seq != 1000 {
		t.Fatalf("sequence reused: %v %v", records, err)
	}
}

func TestMonthlyRetentionRejectsCorruptionWithoutReplacingJournal(t *testing.T) {
	for _, bad := range []string{"{broken\n", "{\"v\":3,\"at\":\"2026-11-01T00:00:00Z\"}\n", "{\"v\":2,\"kind\":\"checkpoint\",\"bytes\":-1,\"at\":\"2026-11-01T00:00:00Z\"}\n"} {
		dir := t.TempDir()
		path := filepath.Join(dir, "usage.journal.jsonl")
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := maintainMonthlyJournal(dir, time.Now().AddDate(1, 0, 0), 0); err == nil {
			t.Fatal("accepted corrupt journal")
		}
		unchanged, _ := os.ReadFile(path)
		if string(unchanged) != bad {
			t.Fatal("original changed on failure")
		}
		entries, _ := os.ReadDir(dir)
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".journal-") {
				t.Fatal("temporary file leaked")
			}
		}
	}
}

func TestMonthlyRetentionRefusesArchiveFailureAndSymlink(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	original := writeRetentionFixture(t, dir, Rec{V: 2, Seq: 1, Kind: RecAdjust, At: now.Add(-time.Hour)})
	if err := os.WriteFile(filepath.Join(dir, "journal-archives"), []byte("blocked"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := maintainMonthlyJournal(dir, now, 0); err == nil {
		t.Fatal("archive failure ignored")
	}
	got, _ := os.ReadFile(filepath.Join(dir, "usage.journal.jsonl"))
	if !bytes.Equal(got, original) {
		t.Fatal("journal changed despite missing backup")
	}
	linkDir := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, "usage.journal.jsonl"), filepath.Join(linkDir, "usage.journal.jsonl")); err != nil {
		t.Fatal(err)
	}
	if _, err := maintainMonthlyJournal(linkDir, now, 0); err == nil {
		t.Fatal("followed journal symlink")
	}
}

func TestMonthlyRetentionExpiresOnlyOwnedArchivesEvenWhenJournalIsSmall(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	writeRetentionFixture(t, dir, Rec{V: 2, Seq: 1, Kind: RecAdjust, At: now})
	archives := filepath.Join(dir, "journal-archives")
	if err := os.Mkdir(archives, 0700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(archives, strings.Repeat("a", 64)+".jsonl.gz")
	fresh := filepath.Join(archives, strings.Repeat("b", 64)+".jsonl.gz")
	unrelated := filepath.Join(archives, "keep-this.jsonl.gz")
	for _, path := range []string{stale, fresh, unrelated} {
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{stale, unrelated} {
		if err := os.Chtimes(path, now.Add(-101*24*time.Hour), now.Add(-101*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := MaintainMonthlyJournal(dir, now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("stale owned archive retained", err)
	}
	for _, path := range []string{fresh, unrelated} {
		if _, err := os.Stat(path); err != nil {
			t.Fatal("wrong archive expired", err)
		}
	}
}

func TestCurrentMonthRetentionNeedsNoTemporaryCopy(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	original := writeRetentionFixture(t, dir,
		Rec{V: 2, Seq: 9, Kind: RecAdjust, Bytes: -1, At: now},
		Rec{V: 2, Seq: 10, Kind: RecReserve, Bytes: 42, At: now.AddDate(0, 0, -9)},
	)
	// Deliberately give the locked helper a nonexistent staging directory.
	// Any attempt to create a copy would fail, including when run as root.
	err := withJournalMaintenanceLock(dir, func(path, archives string) error {
		result, err := maintainMonthlyJournalLocked(filepath.Join(dir, "absent"), path, archives, now, 0)
		if err != nil {
			return err
		}
		if result != (JournalMaintenance{RetainedRecords: 2, ActiveBytes: int64(len(original))}) {
			t.Fatalf("unexpected current-month result: %+v", result)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "usage.journal.jsonl"))
	if err != nil || !bytes.Equal(data, original) {
		t.Fatal("current journal changed", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "journal-archives")); !os.IsNotExist(err) {
		t.Fatal("unexpected archive for current journal", err)
	}
}

func TestRetentionPreservesOutOfOrderPrefixAndBufferedTail(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	first := Rec{V: 2, Seq: 91, Kind: RecAdjust, At: now, Actor: strings.Repeat("x", 130000)}
	old := Rec{V: 2, Seq: 34, Kind: RecAdjust, At: now.Add(-time.Nanosecond)}
	last := Rec{V: 2, Seq: 50, Kind: RecAdjust, At: now.Add(time.Second)}
	writeRetentionFixture(t, dir, first, old, last)
	result, err := maintainMonthlyJournal(dir, now, 0)
	if err != nil || result.RetainedRecords != 2 || result.ArchivedRecords != 1 {
		t.Fatalf("unexpected mixed result: %+v (%v)", result, err)
	}
	want := writeRetentionFixture(t, t.TempDir(), first, last)
	got, err := os.ReadFile(filepath.Join(dir, "usage.journal.jsonl"))
	if err != nil || !bytes.Equal(got, want) || result.ActiveBytes != int64(len(got)) {
		t.Fatal("lost prefix, stale sequence floor or unflushed tail", err)
	}
}

func TestRetentionChecksTailBeforeAndAfterArchiveDecision(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, stamp := range []time.Time{now, now.Add(-time.Hour)} {
		dir := t.TempDir()
		original := writeRetentionFixture(t, dir,
			Rec{V: 2, Kind: RecAdjust, At: now},
			Rec{V: 2, Kind: RecAdjust, At: stamp},
			Rec{V: 2, Kind: RecReserve, Bytes: -1, At: now},
		)
		_, err := maintainMonthlyJournal(dir, now, 0)
		if err == nil || !strings.Contains(err.Error(), "line 3") {
			t.Fatalf("missed corrupt tail: %v", err)
		}
		got, err := os.ReadFile(filepath.Join(dir, "usage.journal.jsonl"))
		if err != nil || !bytes.Equal(got, original) {
			t.Fatal("changed corrupt journal", err)
		}
	}
}

func TestCleanupJournalArchivesLeavesActiveAndUnrelatedFilesAlone(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	archives := filepath.Join(dir, "journal-archives")
	if err := os.Mkdir(archives, 0700); err != nil {
		t.Fatal(err)
	}
	active := filepath.Join(dir, "usage.journal.jsonl")
	stale := filepath.Join(archives, strings.Repeat("a", 64)+".jsonl.gz")
	fresh := filepath.Join(archives, strings.Repeat("b", 64)+".jsonl.gz")
	foreign := filepath.Join(archives, "manual.jsonl.gz")
	left := []string{filepath.Join(dir, ".journal-retain-interrupted"), filepath.Join(archives, ".journal-archive-interrupted")}
	for _, path := range append([]string{active, stale, fresh, foreign}, left...) {
		if err := os.WriteFile(path, []byte("not a journal\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	old := now.Add(-101 * 24 * time.Hour)
	for _, path := range []string{stale, foreign} {
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(archives, ".journal-archive-link")
	if err := os.Symlink(active, link); err != nil {
		t.Fatal(err)
	}
	if err := CleanupJournalArchives(dir, now); err != nil {
		t.Fatal(err)
	}
	for _, path := range append(left, stale) {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("stale archive or temporary file retained", path, err)
		}
	}
	for _, path := range []string{active, fresh, foreign, link} {
		data, err := os.ReadFile(path)
		if err != nil || string(data) != "not a journal\n" {
			t.Fatal("cleanup changed unrelated or active file", path, err)
		}
	}
}

func TestCleanupJournalArchivesRejectsLinkedArchiveDirectory(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	path := filepath.Join(outside, ".journal-archive-outside")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "journal-archives")); err != nil {
		t.Fatal(err)
	}
	if err := CleanupJournalArchives(dir, time.Now()); err == nil {
		t.Fatal("followed archive directory symlink")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("deleted file outside state directory", err)
	}
}
