package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"aravpn/core/plan"
	"aravpn/core/policy"
	"aravpn/internal/service"
	"aravpn/internal/txlog"
)

// Count subscriptions granted policy routing, not variants, devices or
// recent traffic. The stored policy route is a transit profile on port 0.
// An unavailable inventory is distinct from an authoritative zero.
func (s *server) affectedPolicySubscriptions(parent context.Context, svc *service.Service, now time.Time) *int {
	ctx, cancel := context.WithTimeout(parent, time.Second)
	defer cancel()
	path, err := filepath.Abs(svc.State.ControlDB())
	if err != nil {
		return nil
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_pragma=busy_timeout(500)"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil
	}
	defer db.Close()
	owner := ""
	if s.panelIdent != nil {
		owner = s.panelIdent.PanelID
	}
	edge := os.Getenv("ARA_LOCAL_SUB_EDGE")
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT s.id, COALESCE(s.expires_at,'')
 FROM subscriptions s JOIN subscription_profiles p ON p.subscription_id=s.id
 JOIN nodes n ON n.id=p.node_id AND n.ingress_addr=p.ingress_addr
 WHERE s.active=1 AND s.revoked_at IS NULL AND COALESCE(s.transferred_to,'')=''
 AND p.kind='transit' AND p.route_port=0 AND n.role='ru' AND n.revoked_at IS NULL
 AND (?='' OR s.owner_panel=?) AND (?='' OR p.node_id=?)`, owner, owner, edge, edge)
	if err != nil {
		return nil
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id, expiry string
		if rows.Scan(&id, &expiry) != nil {
			return nil
		}
		if expiry != "" {
			at, err := time.Parse(time.RFC3339Nano, expiry)
			if err != nil {
				return nil
			}
			if !at.After(now) {
				continue
			}
		}
		n++
	}
	if rows.Err() != nil {
		return nil
	}
	return &n
}

var policyPlanID = regexp.MustCompile("^policy-[a-f0-9]{16,20}$")

type priorPolicy struct {
	PlanID   string        `json:"replaced_by"`
	Previous policy.Policy `json:"previous"`
}

func policyPriorFile(svc *service.Service) string {
	return filepath.Join(svc.State.PolicyDir(), "policy.previous.json")
}

// Existing LKG is a mirror of the new revision. Store the exact predecessor
// only after the authoritative policy store confirms this operation's commit.
// Duplicate receipts, stale plans and failed applies cannot rotate history.
func (s *server) applyEditedPolicy(svc *service.Service, id, hash string) (*plan.Result, error) {
	s.policyEdit.Lock()
	defer s.policyEdit.Unlock()
	store, err := svc.LoadPolicyStore()
	if err != nil {
		return nil, err
	}
	old, err := store.Load()
	if err != nil {
		return nil, err
	}
	result, err := svc.PolicyApply(id, hash)
	if err != nil || !result.Applied || result.NewRevision != old.Revision+1 {
		return result, err
	}
	current, identity, err := store.LoadState()
	if err == nil && identity != nil && identity.PlanID == id && current.Revision == result.NewRevision {
		if err := plan.WriteJSONAtomic(policyPriorFile(svc), priorPolicy{PlanID: id, Previous: *old}); err != nil {
			// Already committed. Do not claim failure and invite a duplicate
			// change. An applied txlog record may still supply a predecessor.
			log.Print("policy committed, previous policy snapshot unavailable")
		}
	}
	return result, nil
}

// Also handle CLI commits and deployments predating the dedicated snapshot.
// Require an applied outcome for the exact prior revision, plus the active
// operation's matching commit. Never treat a transaction intent as proof.
func policyPredecessor(svc *service.Service, current *policy.Policy, identity *policy.ApplyIdentity) (*policy.Policy, error) {
	if current.Revision <= 0 || identity == nil {
		return nil, nil
	}
	var saved priorPolicy
	if raw, err := os.ReadFile(policyPriorFile(svc)); err == nil && json.Unmarshal(raw, &saved) == nil &&
		saved.PlanID == identity.PlanID && saved.Previous.Revision == current.Revision-1 && saved.Previous.Validate() == nil {
		return &saved.Previous, nil
	}
	journal, err := txlog.Open(filepath.Join(svc.State.PolicyDir(), "policy.txlog.jsonl"))
	if err != nil {
		return nil, err
	}
	var records []struct {
		Kind     string        `json:"kind"`
		PlanID   string        `json:"plan_id"`
		Key      string        `json:"idempotency_key"`
		Revision int64         `json:"new_revision"`
		Expected int64         `json:"expected_revision"`
		Policy   policy.Policy `json:"policy"`
	}
	if err = journal.Read(&records); err != nil {
		return nil, err
	}
	var prior *policy.Policy
	committed := false
	for i := range records {
		tx := &records[i]
		if tx.Kind != "applied" || tx.Expected+1 != tx.Revision || tx.PlanID == "" || tx.Key == "" {
			continue
		}
		if tx.Revision == current.Revision && tx.PlanID == identity.PlanID && tx.Key == identity.IdempotencyKey {
			committed = true
		}
		if tx.Revision == current.Revision-1 && tx.Policy.Validate() == nil {
			prior = &tx.Policy
		}
	}
	if !committed {
		return nil, nil
	}
	return prior, nil
}

func (s *server) handlePolicyPrevious(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.WriteHeader(405)
		return
	}
	svc, err := s.service()
	if err != nil {
		writeErr(w, err)
		return
	}
	s.policyEdit.Lock()
	defer s.policyEdit.Unlock()
	store, err := svc.LoadPolicyStore()
	if err != nil {
		writeErr(w, err)
		return
	}
	current, identity, err := store.LoadState()
	if err != nil {
		writeErr(w, err)
		return
	}
	draft, err := policyPredecessor(svc, current, identity)
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": "POLICY_HISTORY_UNAVAILABLE"})
		return
	}
	if draft == nil {
		writeJSON(w, 404, map[string]string{"error": "NO_PREVIOUS_POLICY"})
		return
	}
	// Revision is the editor's compare-and-swap precondition for a new plan.
	draft.Revision = current.Revision
	writeJSON(w, 200, draft)
}
