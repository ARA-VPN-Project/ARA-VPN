package main

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"aravpn/core/policy"
)

func TestPresetUpgradeBothHistoricalCatalogs(t *testing.T) {
	var ids []string
	for _, p := range routePresets {
		ids = append(ids, p.ID)
	}
	fresh, err := addRoutePresets(policy.Policy{SchemaVersion: 1}, ids)
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]policy.Rule{}
	for _, r := range fresh.Candidate.Rules {
		if strings.HasSuffix(r.ID, "-v013") {
			t.Fatalf("fresh preset generated a delta for %s", r.ID)
		}
		rules[r.ID] = r
	}
	if len(priorPresetLists) != 13 || len(priorPresetLists["preset-tiktok-suffix-extra"]) != 2 || len(priorPresetLists["preset-claude-suffix-extra"]) != 2 {
		t.Fatal("missing legacy catalog")
	}
	for _, version := range []int{0, 1} {
		before := fresh.Candidate
		before.Rules = slices.Clone(before.Rules)
		before.Revision = 44
		expected := map[string][]string{}
		for i, r := range before.Rules {
			history := priorPresetLists[r.ID]
			if len(history) == 0 {
				continue
			}
			old := slices.Clone(history[min(version, len(history)-1)])
			if !slices.IsSorted(old) {
				t.Fatal("unsorted historical match set")
			}
			if version == 1 {
				slices.Reverse(old)
			}
			var current []string
			if len(r.DomainExact) > 0 {
				current = r.DomainExact
				before.Rules[i].DomainExact = old
			} else {
				current = r.DomainSuffix
				before.Rules[i].DomainSuffix = old
			}
			for _, v := range old {
				if !slices.Contains(current, v) {
					t.Fatalf("removed domain in fixture %s", r.ID)
				}
			}
			for _, v := range current {
				if !slices.Contains(old, v) {
					expected[r.ID] = append(expected[r.ID], v)
				}
			}
		}
		if len(expected) != len(priorPresetLists) {
			t.Fatal("missing current rule")
		}
		original, _ := json.Marshal(before)
		result, err := addRoutePresets(before, ids)
		if err != nil {
			t.Fatal(err)
		}
		unchanged, _ := json.Marshal(before)
		if string(original) != string(unchanged) || !reflect.DeepEqual(before.Rules, result.Candidate.Rules[:len(before.Rules)]) || result.Candidate.Revision != 44 {
			t.Fatal("changed original policy")
		}
		if len(result.Candidate.Rules) != len(before.Rules)+len(expected) {
			t.Fatal("missing or duplicate delta", version)
		}
		for _, delta := range result.Candidate.Rules[len(before.Rules):] {
			base, ok := strings.CutSuffix(delta.ID, "-v013")
			want := rules[base]
			names := expected[base]
			if !ok || len(names) == 0 {
				t.Fatal("unexpected delta", delta.ID)
			}
			want.ID = delta.ID
			if len(want.DomainSuffix) > 0 {
				want.DomainSuffix = names
			} else {
				want.DomainExact = names
			}
			if !reflect.DeepEqual(delta, want) {
				t.Fatalf("wrong delta %s", delta.ID)
			}
			delete(expected, base)
		}
		again, err := addRoutePresets(result.Candidate, ids)
		if err != nil || len(again.Added) != 0 || !reflect.DeepEqual(again.Candidate, result.Candidate) {
			t.Fatal("repeat changed migrated policy", err)
		}
	}
}

func TestPresetUpgradePreservesEdits(t *testing.T) {
	base := policy.Rule{ID: "preset-openai-suffix-extra", Enabled: true, Action: policy.ActionForeignPool, Comment: ""}
	for _, p := range routePresets {
		if p.ID == "openai" {
			base.Comment = p.Title
		}
	}
	for name, edit := range map[string]func(*policy.Rule){
		"removed":   func(r *policy.Rule) { r.DomainSuffix = r.DomainSuffix[1:] },
		"replaced":  func(r *policy.Rule) { r.DomainSuffix[0] = "local.example" },
		"extended":  func(r *policy.Rule) { r.DomainSuffix = append(r.DomainSuffix, "local.example") },
		"disabled":  func(r *policy.Rule) { r.Enabled = false },
		"comment":   func(r *policy.Rule) { r.Comment = "manually managed" },
		"ports":     func(r *policy.Rule) { r.Proto = policy.ProtoTCP; r.Ports = []policy.PortRange{{From: 443, To: 443}} },
		"transport": func(r *policy.Rule) { r.Proto = policy.ProtoTCP },
		"fallback":  func(r *policy.Rule) { disabled := false; r.AllowRUFallback = &disabled },
		"action":    func(r *policy.Rule) { r.Action = policy.ActionBlock },
	} {
		t.Run(name, func(t *testing.T) {
			r := base
			r.DomainSuffix = []string{"chatgpt.site", "openai.org"}
			edit(&r)
			result, err := addRoutePresets(policy.Policy{SchemaVersion: 1, Rules: []policy.Rule{r}}, []string{"openai"})
			if err != nil || !reflect.DeepEqual(result.Candidate.Rules[0], r) {
				t.Fatal("lost edit", err)
			}
			for _, m := range result.Candidate.Rules {
				if m.ID == r.ID+"-v013" {
					t.Fatal("expanded edited rule")
				}
			}
			assertPresetRoute(t, result.Candidate, "searchgpt.com", "")
			if name == "removed" {
				assertPresetRoute(t, result.Candidate, "chatgpt.site", "")
			}
		})
	}
	base.DomainSuffix = []string{"chatgpt.site", "openai.org"}
	delta := policy.Rule{ID: base.ID + "-v013", Enabled: false, Action: policy.ActionForeignPool, DomainSuffix: []string{"local.example"}}
	for _, before := range [][]policy.Rule{{base, delta}, {delta}} {
		result, err := addRoutePresets(policy.Policy{SchemaVersion: 1, Rules: before}, []string{"openai"})
		if err != nil || !reflect.DeepEqual(result.Candidate.Rules[:len(before)], before) {
			t.Fatal("changed custom delta", err)
		}
		assertPresetRoute(t, result.Candidate, "searchgpt.com", "")
	}
}

func TestPresetUpgradeEveryPack(t *testing.T) {
	packs := map[string][]string{}
	for _, p := range routePresets {
		for _, tag := range strings.Fields(p.Pack) {
			packs[tag] = append(packs[tag], p.ID)
		}
	}
	for name, ids := range packs {
		t.Run(name, func(t *testing.T) {
			draft, err := addRoutePresets(policy.Policy{SchemaVersion: 1}, ids)
			if err != nil {
				t.Fatal(err)
			}
			count := len(draft.Candidate.Rules)
			want := 0
			for i, r := range draft.Candidate.Rules {
				history := priorPresetLists[r.ID]
				if len(history) == 0 {
					continue
				}
				if len(r.DomainSuffix) > 0 {
					draft.Candidate.Rules[i].DomainSuffix = history[0]
				} else {
					draft.Candidate.Rules[i].DomainExact = history[0]
				}
				want++
			}
			next, err := addRoutePresets(draft.Candidate, ids)
			if err != nil || len(next.Candidate.Rules) != count+want {
				t.Fatal("pack upgrade", err)
			}
			again, err := addRoutePresets(next.Candidate, ids)
			if err != nil || len(again.Added) != 0 || !reflect.DeepEqual(again.Candidate, next.Candidate) {
				t.Fatal("repeat package upgrade", err)
			}
		})
	}
}
