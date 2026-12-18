package main

import (
	"slices"
	"strings"
	"testing"

	"aravpn/core/policy"
)

// Check matching in the generated draft, including the boundary between
// individual storage endpoints and other tenants on the same CDN.
func TestRoutePresetBundleCoverage(t *testing.T) {
	for tag, hosts := range map[string][]string{
		"ai-full":  {"api.anthropic.com", "ws.chatgpt.com", "openaiassets.blob.core.windows.net", "cas-server.xethub.hf.co", "api.deepseeksvc.com", "cdn.windsurf.com", "api.groq.com", "api.githubcopilot.com", "chat.qwen.ai", "console.groq.com", "claudeusercontent.com", "openrouter.ai", "api.elevenlabs.io", "api.midjourney.com", "grok.x.com"},
		"games":    {"game-assets.brawlstarsgame.com", "supercell.helpshift.com", "roblox-api.arkoselabs.com", "cdn.steamstatic.com", "steampipe.akamaized.net", "store.epicgames.com", "playvalorant.com", "api.minecraftservices.com", "xboxlive.com", "playstationnetwork.com", "nintendoswitch.com"},
		"software": {"github-production-release-asset-2e65be.s3.amazonaws.com", "productionresultssa19.blob.core.windows.net", "docker-images-prod.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com", "update.code.visualstudio.com", "vscode-sync.trafficmanager.net", "api.jetbrains.ai", "static.rust-lang.org", "pkgs.k8s.io", "pypa.io", "bitbucket.org", "adobelogin.com", "trellocdn.com"},
		"stream":   {"p16-tiktokcdn-com.akamaized.net", "discordpartygames.com", "sc-gw.com", "audio-ak-spotify-com.akamaized.net", "reddit.map.fastly.net", "netflixdnstest10.com", "sndcdn.com", "vimeocdn.com", "disneyplus.com", "pv-cdn.net"},
	} {
		var ids []string
		for _, p := range routePresets {
			if slices.Contains(strings.Fields(p.Pack), tag) {
				ids = append(ids, p.ID)
			}
		}
		draft, err := addRoutePresets(policy.Policy{SchemaVersion: 1}, ids)
		if err != nil {
			t.Fatalf("%s: %v", tag, err)
		}
		for _, host := range hosts {
			assertPresetRoute(t, draft.Candidate, host, policy.ActionForeignPool)
		}
		for _, other := range []string{"random.akamaized.net", "other.cloudfront.net", "unrelated.s3.amazonaws.com", "unrelated.blob.core.windows.net", "other.helpshift.com", "another.trafficmanager.net", "another.r2.cloudflarestorage.com", "other.map.fastly.net", "github.com.example.com", "other.supercell.com", "another.arkoselabs.com", "another.b-cdn.net", "notsteamcommunity.com"} {
			assertPresetRoute(t, draft.Candidate, other, "")
		}
	}
}

func TestRoutePresetAllBundlesAreIdempotent(t *testing.T) {
	ids := make([]string, 0, len(routePresets))
	for _, p := range routePresets {
		ids = append(ids, p.ID)
	}
	draft, err := addRoutePresets(policy.Policy{SchemaVersion: 1}, ids)
	if err != nil {
		t.Fatal(err)
	}
	again, err := addRoutePresets(draft.Candidate, ids)
	if err != nil || len(again.Added) != 0 || len(again.Candidate.Rules) != len(draft.Candidate.Rules) {
		t.Fatal("duplicate merge", err)
	}
	assertPresetRoute(t, draft.Candidate, "gosuslugi.ru", policy.ActionDirect)
}
