package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"aravpn/core/policy"
)

//go:embed route_presets.json
var routePresetJSON []byte

// The stock 0.1.2 and locally extended catalogs share rule IDs. This
// frozen subset contains only historical -extra lists that grew in 0.1.3.
// Each list is sorted so policy canonicalization preserves its identity.
//
//go:embed route_presets_before_013.json
var priorPresetJSON []byte

var priorPresetLists = func() map[string][][]string {
	var sets map[string][][]string
	if err := json.Unmarshal(priorPresetJSON, &sets); err != nil {
		panic(err)
	}
	return sets
}()

// Only an intact previous catalog rule qualifies for an additive delta.
// Compare all metadata as well as the complete match set, never just its
// length or a subset. Leave the input policy and its backing arrays alone.
func presetDelta013(previous, template policy.Rule, kind string, current []string) []string {
	var values []string
	switch kind {
	case "suffix":
		values, previous.DomainSuffix = previous.DomainSuffix, nil
	case "host":
		values, previous.DomainExact = previous.DomainExact, nil
	default:
		return nil
	}
	if !reflect.DeepEqual(previous, template) {
		return nil
	}
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	for _, stock := range priorPresetLists[template.ID] {
		if !slices.Equal(sorted, stock) {
			continue
		}
		var delta []string
		for _, value := range current {
			if !slices.Contains(stock, value) {
				delta = append(delta, value)
			}
		}
		return delta
	}
	return nil
}

type routePreset struct {
	StrictForeign bool          `json:"strict_foreign,omitempty"`
	ID            string        `json:"id"`
	Title         string        `json:"title"`
	Pack          string        `json:"pack"`
	Action        policy.Action `json:"action"`
	Suffix        []string      `json:"suffix"`
	Exact         []string      `json:"exact"`
	CIDR          []string      `json:"cidr,omitempty"`
	ExtraSuffix   []string      `json:"extra_suffix,omitempty"`
	ExtraExact    []string      `json:"extra_exact,omitempty"`
	Examples      []string      `json:"examples"`
	Optional      bool          `json:"optional"`
}

var routePresets = func() []routePreset {
	var catalog []routePreset
	if err := json.Unmarshal(routePresetJSON, &catalog); err != nil {
		panic(err)
	}
	for i := range catalog {
		item := &catalog[i]
		if item.Action == policy.ActionForeignPool {
			item.Pack += " maximum"
			if !strings.Contains(" "+item.Pack+" ", " adult ") {
				item.Pack += " mainstream"
			}
		}
	}
	return catalog
}()

type presetDraft struct {
	Candidate policy.Policy `json:"candidate"`
	Added     []string      `json:"added"`
	Existing  []string      `json:"existing"`
}

// Merge only adds rules to the draft. Earlier rules keep precedence and
// repeated additions preserve any operator edits to existing preset IDs.
func addRoutePresets(candidate policy.Policy, selected []string) (presetDraft, error) {
	result := presetDraft{Candidate: candidate, Added: []string{}, Existing: []string{}}
	result.Candidate.Rules = append([]policy.Rule(nil), candidate.Rules...)
	wanted := make(map[string]bool, len(selected))
	for _, id := range selected {
		wanted[id] = true
	}
	known := make(map[string]policy.Rule, len(candidate.Rules))
	for _, rule := range candidate.Rules {
		known[rule.ID] = rule
	}
	for _, preset := range routePresets {
		if !wanted[preset.ID] {
			continue
		}
		delete(wanted, preset.ID)
		added, existing := false, false
		for _, match := range []struct {
			kind   string
			update bool
			values []string
		}{
			{"suffix", false, preset.Suffix}, {"host", false, preset.Exact}, {"cidr", false, preset.CIDR},
			{"suffix", true, preset.ExtraSuffix}, {"host", true, preset.ExtraExact},
		} {
			if len(match.values) == 0 {
				continue
			}
			id := "preset-" + preset.ID + "-" + match.kind
			if match.update {
				// An existing preset ID may have been edited by the operator.
				// Add catalog extensions as separate rules without rewriting it.
				id += "-extra"
			}
			rule := policy.Rule{ID: id, Enabled: true, Action: preset.Action, Comment: preset.Title}
			if preset.StrictForeign {
				noFallback := false
				rule.AllowRUFallback = &noFallback
			}
			// A previously imported delta, even an edited or disabled one,
			// takes precedence. Do not recreate a removed base beside it.
			if _, exists := known[id+"-v013"]; match.update && exists {
				existing = true
				continue
			}
			if previous, exists := known[id]; exists {
				existing = true
				if !match.update {
					continue
				}
				match.values = presetDelta013(previous, rule, match.kind, match.values)
				if len(match.values) == 0 {
					continue
				}
				rule.ID += "-v013"
			}
			// The policy combines different match types with AND.
			// Separate rules make exact hosts, suffixes and CIDRs alternatives.
			switch match.kind {
			case "suffix":
				rule.DomainSuffix = match.values
			case "host":
				rule.DomainExact = match.values
			case "cidr":
				rule.CIDR = match.values
			}
			result.Candidate.Rules = append(result.Candidate.Rules, rule)
			added = true
		}
		if added {
			result.Added = append(result.Added, preset.Title)
		}
		if existing {
			result.Existing = append(result.Existing, preset.Title)
		}
	}
	if len(wanted) != 0 {
		return presetDraft{}, fmt.Errorf("unknown route preset")
	}
	if err := result.Candidate.Validate(); err != nil {
		return presetDraft{}, err
	}
	return result, nil
}

func (s *server) handleRoutePresets(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"presets": routePresets})
	case http.MethodPost:
		var request struct {
			Candidate policy.Policy `json:"candidate"`
			Selected  []string      `json:"selected"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&request); err != nil ||
			len(request.Selected) == 0 || len(request.Selected) > len(routePresets) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "VALIDATION_FAILED"})
			return
		}
		result, err := addRoutePresets(request.Candidate, request.Selected)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, result)
	default:
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
