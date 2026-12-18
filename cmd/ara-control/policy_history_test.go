package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"aravpn/core/policy"
	"aravpn/internal/controlstore"
	"aravpn/internal/service"
)

func testPolicyHistory(t *testing.T) *server {
	t.Helper()
	s := ingressTestServer(t)
	svc, err := service.New(service.StateDir{Root: s.stateDir})
	if err != nil {
		t.Fatal(err)
	}
	s.svc = svc
	t.Cleanup(svc.Stop)
	return s
}

func TestPolicySubscriptionImpact(t *testing.T) {
	s := testPolicyHistory(t)
	ctx := context.Background()
	if n := s.affectedPolicySubscriptions(ctx, s.svc, time.Now()); n != nil {
		t.Fatal("missing inventory counted as zero")
	}
	st, err := s.svc.OpenControlStore()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err = st.AddNodeFull("edge", "RU", "ru", 1, "edge.example:443", "edge.example"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if n := s.affectedPolicySubscriptions(ctx, s.svc, now); n == nil || *n != 0 {
		t.Fatal("authoritative zero missing")
	}
	routed := controlstore.SubscriptionProfile{LabelRU: "Тест", LabelEn: "Test", Kind: "transit", NodeID: "edge", IngressAddr: "edge.example:443", Protocol: "vless", Transport: "both", Protocols: "mixed"}
	pinned := routed
	pinned.RoutePort = 10443
	direct := routed
	direct.Kind = "direct"
	db, err := sql.Open("sqlite", s.svc.State.ControlDB())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i, profiles := range [][]controlstore.SubscriptionProfile{{routed, routed, pinned}, {pinned}, {direct}, {routed}, {routed}, {routed}, {routed}} {
		sub, _, err := st.ProvisionLocalSubscription("test", "test", "owner", nil, 0, nil, profiles)
		if err != nil {
			t.Fatal(err)
		}
		if i >= 3 {
			clause := []string{"active=0", "revoked_at='2025-01-01T00:00:00Z'", "transferred_to='other'", "expires_at='2001-01-01T00:00:00Z'"}[i-3]
			if _, err := db.Exec("UPDATE subscriptions SET "+clause+" WHERE id=?", sub.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	out := ingressTestRequest(t, s, "/api/v1/policy/diff-plan", "POST", ingressTestJSON(t, policy.DefaultPolicy()), 202)
	var resp struct {
		Affected *int `json:"affected_subscriptions"`
	}
	if json.Unmarshal(out, &resp) != nil || resp.Affected == nil || *resp.Affected != 1 {
		t.Fatalf("incorrect affected count: %s", out)
	}
}

func TestPolicyHistoryDraftStaleAndReplay(t *testing.T) {
	s := testPolicyHistory(t)
	const path = "/api/v1/policy/previous"
	const apply = "/api/v1/policy/apply"
	ingressTestRequest(t, s, path, "GET", nil, 401)
	ingressTestRequest(t, s, path, "POST", nil, 405)
	ingressTestRequest(t, s, path, "GET", nil, 404)
	draft := func() policy.Policy {
		var got policy.Policy
		if json.Unmarshal(ingressTestRequest(t, s, path, "GET", nil, 200), &got) != nil {
			t.Fatal("invalid draft")
		}
		return got
	}
	stage := func(p *policy.Policy) []byte {
		raw := ingressTestRequest(t, s, "/api/v1/policy/diff-plan", "POST", ingressTestJSON(t, p), 202)
		if !strings.Contains(string(raw), `"affected_subscriptions":null`) {
			t.Fatal("missing null impact")
		}
		return raw
	}
	first := policy.DefaultPolicy()
	first.DefaultAction = policy.ActionRUExit
	a := stage(first)
	b := stage(policy.DefaultPolicy())
	ingressTestRequest(t, s, apply, "POST", a, 200)
	prev := draft()
	if prev.Revision != 1 || prev.DefaultAction != "" {
		t.Fatal("first apply did not capture existing policy")
	}
	ingressTestRequest(t, s, apply, "POST", b, 409)
	ingressTestRequest(t, s, apply, "POST", a, 200)
	if p := draft(); p.DefaultAction != "" || p.Revision != 1 {
		t.Fatal("stale plan rotated policy")
	}
	current, err := s.svc.PolicyGet()
	if err != nil || current.DefaultAction != policy.ActionRUExit {
		t.Fatal("draft GET modified active state")
	}
	c := stage(&prev)
	var bad map[string]any
	json.Unmarshal(c, &bad)
	bad["plan_hash"] = "bad"
	ingressTestRequest(t, s, apply, "POST", ingressTestJSON(t, bad), 400)
	if p := draft(); p.DefaultAction != "" || p.Revision != 1 {
		t.Fatal("failed plan rotated policy")
	}
	ingressTestRequest(t, s, apply, "POST", c, 200)
	ingressTestRequest(t, s, apply, "POST", a, 200)
	if p := draft(); p.Revision != 2 || p.DefaultAction != policy.ActionRUExit {
		t.Fatal("previous draft missing")
	}
	// A CLI commit bypasses the panel snapshot. Use only a verified applied history row.
	plan, hash, err := s.svc.PolicyPlan(first, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.svc.PolicyApply(plan.ID, hash); err != nil {
		t.Fatal(err)
	}
	if p := draft(); p.Revision != 3 || p.DefaultAction != "" {
		t.Fatal("ignored CLI commit")
	}
}

func TestPolicyHistoryConcurrentConfirmation(t *testing.T) {
	s := testPolicyHistory(t)
	var wg sync.WaitGroup
	statuses := make(chan int, 2)
	var bodies []string
	for _, action := range []policy.Action{policy.ActionRUExit, policy.ActionForeignPool} {
		p := policy.DefaultPolicy()
		p.DefaultAction = action
		bodies = append(bodies, string(ingressTestRequest(t, s, "/api/v1/policy/diff-plan", "POST", ingressTestJSON(t, p), 202)))
	}
	for _, raw := range bodies {
		wg.Go(func() {
			r := httptest.NewRequest("POST", "/api/v1/policy/apply", strings.NewReader(raw))
			r.Header.Set("Authorization", "Bearer "+s.token)
			w := httptest.NewRecorder()
			s.mux.ServeHTTP(w, r)
			statuses <- w.Code
		})
	}
	wg.Wait()
	a, b := <-statuses, <-statuses
	if !(a == 200 && b == 409 || a == 409 && b == 200) {
		t.Fatalf("unexpected race %d/%d", a, b)
	}
	var prev policy.Policy
	if json.Unmarshal(ingressTestRequest(t, s, "/api/v1/policy/previous", "GET", nil, 200), &prev) != nil || prev.Revision != 1 || prev.DefaultAction != "" {
		t.Fatal("wrong rollback after race")
	}
}
