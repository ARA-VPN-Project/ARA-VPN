package limits

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// MonthlyBudget describes one Edge subscription. Device limits are applied
// immediately after replay by SetDeviceLimit, before the ledger is published.
type MonthlyBudget struct {
	AccountID string
	Limit     *int64
	Devices   []string
}

// RestoreMonthlyLedgers restores all requested accounts and devices from a
// single locked snapshot. A nil journal means cold start. On reload the
// caller passes only missing subscriptions and keeps serving existing ones.
// The bool indicates that the cold snapshot contained prior-month records.
func RestoreMonthlyLedgers(dir string, j *FileJournal, budgets map[string]MonthlyBudget, now time.Time) (*FileJournal, map[string]*QuotaLedger, bool, error) {
	cold := j == nil
	path := filepath.Join(dir, "usage.journal.jsonl")
	if cold {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, nil, false, err
		}
		j = &FileJournal{path: path, seen: make(map[ScopeID]struct{})}
	} else if j.path != path || j.seen == nil {
		return nil, nil, false, fmt.Errorf("monthly journal changed during reload")
	}
	period := DefaultPeriod()
	start, _, err := period.Window(now)
	if err != nil {
		return nil, nil, false, err
	}
	ledgers := make(map[string]*QuotaLedger, len(budgets))
	// An older configuration may map more than one subscription to one
	// account. Replay into every matching tracker, keeping its own limit.
	byScope := make(map[ScopeID][]*QuotaTracker)
	var scopes []ScopeID
	for id, b := range budgets {
		cfg := QuotaConfig{Period: period, TotalBytes: b.Limit}
		scope := ScopeID{AccountID: b.AccountID}
		account, err := emptyTracker(scope, cfg, j, now)
		if err != nil {
			return nil, nil, false, err
		}
		l := ledgerForTracker(account)
		ledgers[id] = l
		byScope[scope] = append(byScope[scope], account)
		scopes = append(scopes, scope)
		for _, device := range b.Devices {
			if device == "" || l.devices[device] != nil {
				continue
			}
			ds := ScopeID{AccountID: b.AccountID, DeviceID: device}
			tracker, err := emptyTracker(ds, cfg, j, now)
			if err != nil {
				return nil, nil, false, err
			}
			l.devices[device] = tracker
			byScope[ds] = append(byScope[ds], tracker)
			scopes = append(scopes, ds)
		}
	}
	older := false
	number := 0
	replay := func(r Rec) error {
		number++
		if err := validateMonthlyRecord(r, number); err != nil {
			return err
		}
		if cold {
			j.observe(r)
		}
		if r.At.Before(start) {
			older = true
			return nil
		}
		for _, t := range byScope[r.Scope] {
			if err := t.applyReplayLocked(r); err != nil {
				return err
			}
		}
		return nil
	}
	if cold {
		err = j.openAndReplay(replay)
	} else {
		err = j.replayScopes(scopes, replay)
	}
	if err != nil {
		return nil, nil, false, err
	}
	return j, ledgers, older, nil
}

// The journal assigns sequence numbers to all scopes. Reuse its writer
// across reloads. A formerly removed account may still have spent bytes,
// so never assume its budget is new just because it is absent in memory.
func (j *FileJournal) replayScopes(scopes []ScopeID, apply func(Rec) error) error {
	if j.seen == nil {
		return j.visit(apply)
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, s := range scopes {
		if _, ok := j.seen[s]; ok {
			return j.visit(apply)
		}
	}
	return nil
}
