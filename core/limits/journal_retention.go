package limits

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// JournalMaintenance describes a completed, verified replacement. Current
// monthly UTC records are never aggregated, so quota replay is unchanged.
type JournalMaintenance struct {
	ArchivedRecords int64 `json:"archived_records"`
	RetainedRecords int64 `json:"retained_records"`
	ActiveBytes     int64 `json:"active_bytes"`
}

// MaintainMonthlyJournal is for Edge's DefaultPeriod ledgers only. It keeps
// the current month and a sequence high-water record, archives a verified FULL
// original before replacement, and expires only its own archives after 100 days.
// A maintenance error never authorizes resetting accounting or serving without
// quotas. The stable writer lock also serializes the emergency operator tool.
func MaintainMonthlyJournal(stateDir string, now time.Time) (JournalMaintenance, error) {
	return maintainMonthlyJournal(stateDir, now, 32<<20)
}

// CleanupJournalArchives removes abandoned maintenance files and expires old
// archives under the same lock as retention. It does not open the active
// journal. Edge uses it after replay has established there is nothing to rotate.
func CleanupJournalArchives(stateDir string, now time.Time) error {
	return withJournalMaintenanceLock(stateDir, func(_, archives string) error {
		return expireJournalArchives(archives, now)
	})
}

func maintainMonthlyJournal(stateDir string, now time.Time, minBytes int64) (result JournalMaintenance, err error) {
	err = withJournalMaintenanceLock(stateDir, func(path, archives string) error {
		var maintenanceErr error
		result, maintenanceErr = maintainMonthlyJournalLocked(stateDir, path, archives, now, minBytes)
		return maintenanceErr
	})
	return result, err
}

func withJournalMaintenanceLock(stateDir string, run func(path, archives string) error) error {
	path := filepath.Join(stateDir, "usage.journal.jsonl")
	archives := filepath.Join(stateDir, "journal-archives")
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = flockExclusive(lock); err != nil {
		return err
	}
	defer funlock(lock)
	if info, err := os.Lstat(archives); err == nil && !info.IsDir() {
		return fmt.Errorf("archive path must be a directory")
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	// Only this maintenance operation uses these names, and the lock proves
	// none is live. Remove leftovers from an interrupted previous attempt.
	for _, location := range []struct{ dir, prefix string }{{stateDir, ".journal-retain-"}, {archives, ".journal-archive-"}} {
		entries, readErr := os.ReadDir(location.dir)
		if readErr != nil && !os.IsNotExist(readErr) {
			return readErr
		}
		for _, entry := range entries {
			if entry.Type().IsRegular() && strings.HasPrefix(entry.Name(), location.prefix) {
				if err := os.Remove(filepath.Join(location.dir, entry.Name())); err != nil {
					return err
				}
			}
		}
	}
	return run(path, archives)
}

func retentionRecord(line []byte, number int) (Rec, error) {
	var record Rec
	if err := json.Unmarshal(line, &record); err != nil {
		return Rec{}, fmt.Errorf("journal line %d unreadable", number)
	}
	return record, validateMonthlyRecord(record, number)
}

func validateMonthlyRecord(record Rec, number int) error {
	if record.V != JournalVersion || record.At.IsZero() {
		return fmt.Errorf("journal line %d has unsupported version or timestamp", number)
	}
	switch record.Kind {
	case RecReserve, RecCheckpoint:
		if record.Bytes < 0 {
			return fmt.Errorf("journal line %d has negative reservation/checkpoint", number)
		}
	case RecAdjust:
	default:
		return fmt.Errorf("journal line %d has unsupported kind", number)
	}
	return nil
}

func maintainMonthlyJournalLocked(stateDir, path, archives string, now time.Time, minBytes int64) (result JournalMaintenance, err error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return result, nil
	}
	if err != nil {
		return result, err
	}
	if !info.Mode().IsRegular() {
		return result, fmt.Errorf("journal must be a regular file")
	}
	result.ActiveBytes = info.Size()
	if info.Size() < minBytes {
		return result, expireJournalArchives(archives, now)
	}
	cutoff, _, err := DefaultPeriod().Window(now)
	if err != nil {
		return result, err
	}
	// Most runs find only the current month. Validate every line on that
	// path, but never allocate a temporary copy. Records can be out of
	// order, so only a stale record permits an early exit. In that case
	// the same lock protects a fresh pass from the beginning of the file.
	needsArchive := errors.New("journal contains previous periods")
	err = scanJournalFile(path, func(line []byte, number int) error {
		record, err := retentionRecord(line, number)
		if err != nil {
			return err
		}
		if record.At.Before(cutoff) {
			return needsArchive
		}
		result.RetainedRecords++
		return nil
	})
	if err == nil {
		return result, expireJournalArchives(archives, now)
	}
	if err != needsArchive {
		return JournalMaintenance{}, err
	}
	result.RetainedRecords = 0
	remaining, err := os.CreateTemp(stateDir, ".journal-retain-*")
	if err != nil {
		return result, err
	}
	defer os.Remove(remaining.Name())
	defer remaining.Close()
	writer := bufio.NewWriterSize(remaining, 64*1024)
	writeRecord := func(line []byte) error {
		if _, err := writer.Write(line); err != nil {
			return err
		}
		return writer.WriteByte('\n')
	}
	var highSeq uint64
	var highRecord []byte
	var highRetained bool
	err = scanJournalFile(path, func(line []byte, number int) error {
		record, err := retentionRecord(line, number)
		if err != nil {
			return err
		}
		keep := !record.At.Before(cutoff)
		if record.Seq >= highSeq {
			highSeq, highRetained = record.Seq, keep
			if !keep {
				highRecord = append(highRecord[:0], line...)
			}
		}
		if !keep {
			result.ArchivedRecords++
			return nil
		}
		result.RetainedRecords++
		return writeRecord(line)
	})
	if err != nil {
		return JournalMaintenance{}, err
	}
	if result.ArchivedRecords == 0 {
		return result, expireJournalArchives(archives, now)
	}
	if !highRetained {
		if err := writeRecord(highRecord); err != nil {
			return JournalMaintenance{}, err
		}
	}
	if err := writer.Flush(); err != nil {
		return JournalMaintenance{}, err
	}
	if err := remaining.Chmod(info.Mode().Perm()); err != nil {
		return JournalMaintenance{}, err
	}
	if err := remaining.Sync(); err != nil {
		return JournalMaintenance{}, err
	}
	if err := os.MkdirAll(archives, 0700); err != nil {
		return JournalMaintenance{}, err
	}
	if info, err := os.Lstat(archives); err != nil || !info.IsDir() {
		return JournalMaintenance{}, fmt.Errorf("archive path must be a directory")
	}
	if err := archiveJournal(path, archives); err != nil {
		return JournalMaintenance{}, err
	}
	if err := os.Rename(remaining.Name(), path); err != nil {
		return JournalMaintenance{}, err
	}
	if err := syncJournalDirectory(stateDir); err != nil {
		return JournalMaintenance{}, err
	}
	info, err = os.Stat(path)
	if err != nil {
		return JournalMaintenance{}, err
	}
	result.ActiveBytes = info.Size()
	return result, expireJournalArchives(archives, now)
}

func archiveJournal(path, archives string) error {
	source, err := os.Open(path)
	if err != nil {
		return err
	}
	defer source.Close()
	saved, err := os.CreateTemp(archives, ".journal-archive-*")
	if err != nil {
		return err
	}
	defer saved.Close()
	defer os.Remove(saved.Name())
	digest := sha256.New()
	compressed := gzip.NewWriter(saved)
	if _, err := io.Copy(io.MultiWriter(compressed, digest), source); err != nil {
		return err
	}
	if err := compressed.Close(); err != nil {
		return err
	}
	if err := saved.Sync(); err != nil {
		return err
	}
	if _, err := saved.Seek(0, io.SeekStart); err != nil {
		return err
	}
	check, err := gzip.NewReader(saved)
	if err != nil {
		return err
	}
	defer check.Close()
	verified := sha256.New()
	if _, err := io.Copy(verified, check); err != nil {
		return err
	}
	if hex.EncodeToString(digest.Sum(nil)) != hex.EncodeToString(verified.Sum(nil)) {
		return fmt.Errorf("journal archive verification failed")
	}
	name := filepath.Join(archives, hex.EncodeToString(digest.Sum(nil))+".jsonl.gz")
	if err := os.Rename(saved.Name(), name); err != nil {
		return err
	}
	return syncJournalDirectory(archives)
}

func syncJournalDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func expireJournalArchives(path string, now time.Time) error {
	entries, err := os.ReadDir(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type()&os.ModeSymlink != 0 || !strings.HasSuffix(name, ".jsonl.gz") {
			continue
		}
		hexDigest := strings.TrimSuffix(name, ".jsonl.gz")
		if digest, err := hex.DecodeString(hexDigest); err != nil || len(digest) != sha256.Size {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() && info.ModTime().Before(now.Add(-100*24*time.Hour)) {
			if err := os.Remove(filepath.Join(path, name)); err != nil {
				return err
			}
		}
	}
	return syncJournalDirectory(path)
}
