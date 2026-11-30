package limits

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJournalVisitPinsInputSizeAndPreservesLongRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.journal.jsonl")
	first := Rec{V: JournalVersion, Seq: 4, Kind: RecAdjust, Bytes: 3, Actor: strings.Repeat("x", 130000), At: testNow}
	next := Rec{V: JournalVersion, Seq: 5, Kind: RecAdjust, Bytes: 2, At: testNow}
	data, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	journal := &FileJournal{path: path}
	count := 0
	if err := journal.visit(func(record Rec) error {
		count++
		if record.Seq != first.Seq || record.Actor != first.Actor {
			t.Fatal("record spanning reader buffers changed")
		}
		file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		defer file.Close()
		return json.NewEncoder(file).Encode(next)
	}); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("visit followed a concurrent append: %d records", count)
	}
	replayed, err := journal.Load()
	if err != nil || len(replayed) != 2 || replayed[1].Seq != next.Seq {
		t.Fatalf("subsequent replay missed confirmed append: %d records, %v", len(replayed), err)
	}
}

func TestStreamingQuotaReplayStillValidatesUnrelatedScopes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "usage.journal.jsonl")
	journal := &FileJournal{path: path}
	for _, suffix := range []string{
		"{broken\n",
		"{\"v\":3,\"scope\":{\"account_id\":\"other\"}}\n",
	} {
		if err := os.WriteFile(path, []byte(suffix), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewQuotaTracker(ScopeID{AccountID: "current"}, QuotaConfig{Period: DefaultPeriod()}, journal, testNow); err == nil {
			t.Fatal("unrelated corrupt record accepted")
		}
	}
}
