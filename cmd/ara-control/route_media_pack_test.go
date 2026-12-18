package main

import (
	"aravpn/core/policy"
	"slices"
	"strings"
	"testing"
)

func TestOptionalSocialGamesPack(t *testing.T) {
	var ids, adult []string
	for _, p := range routePresets {
		if slices.Contains(strings.Fields(p.Pack), "social-games") {
			ids = append(ids, p.ID)
		}
		if slices.Contains(strings.Fields(p.Pack), "adult") {
			adult = append(adult, p.ID)
		}
		if (p.ID == "pornhub" || p.ID == "xvideos") && (!p.Optional || !slices.Contains(strings.Fields(p.Pack), "adult")) {
			t.Fatal("adult preset must be opt-in")
		}
	}
	if !slices.Equal(ids, []string{"tiktok", "brawl-stars"}) || !slices.Equal(adult, []string{"pornhub", "xvideos"}) {
		t.Fatal(ids)
	}
	ids = append(ids, adult...)
	ids = append(ids, "claude", "google", "meta")
	draft, err := addRoutePresets(policy.Policy{SchemaVersion: 1}, ids)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"meta.ai", "workplace.com", "oculus.com", "google.dev", "firebase.com", "game.brawlstarsgame.com", "id.supercell.com", "www.pornhub.com", "ev.phncdn.com", "static-hw.xvideos-cdn.com", "www.xvideos.com", "api.anthropic.com", "claude.ai", "servd-anthropic-website.b-cdn.net", "www.tiktok.com", "p16.tiktokeu-cdn.com"} {
		assertPresetRoute(t, draft.Candidate, host, policy.ActionForeignPool)
	}
	for _, host := range []string{"othersite.b-cdn.net", "unrelated.akamaized.net", "example.com", "notxvideos.com", "notbrawlstars.com", "other.supercell.com", "tiktok.com.example.com", "notpornhub.com"} {
		assertPresetRoute(t, draft.Candidate, host, "")
	}
	second, err := addRoutePresets(draft.Candidate, ids)
	if err != nil || len(second.Added) != 0 || len(second.Candidate.Rules) != len(draft.Candidate.Rules) {
		t.Fatal("duplicate merge")
	}
}
