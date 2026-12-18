package main

import (
	"context"
	"log"
	"time"

	"aravpn/core/limits"
)

func maintainAccountingJournal(stateDir string, now time.Time) {
	result, err := limits.MaintainMonthlyJournal(stateDir, now)
	if err != nil {
		// Leave the original journal and quota enforcement in place. An
		// archival failure must not reset usage or hide replay corruption.
		log.Printf("QUOTA_MAINTENANCE_FAILED: учёт остаётся включён / quota enforcement remains enabled: %v", err)
	} else if result.ArchivedRecords > 0 {
		log.Printf("QUOTA_JOURNAL_ARCHIVED: records=%d retained=%d active_bytes=%d", result.ArchivedRecords, result.RetainedRecords, result.ActiveBytes)
	}
}

func runAccountingMaintenance(ctx context.Context, stateDir string) {
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			maintainAccountingJournal(stateDir, now)
		}
	}
}

// A cold replay already classified the active journal. A second scan is
// necessary only when there may actually be records to archive.
func (dp *edgeDatapath) finishJournalStartup(now time.Time) {
	dir := dp.cfg.StateDir
	if dp.priorPeriod {
		maintainAccountingJournal(dir, now)
	} else if err := limits.CleanupJournalArchives(dir, now); err != nil {
		log.Printf("QUOTA_MAINTENANCE_FAILED: очистка архивов / archive cleanup: %v", err)
	}
}
