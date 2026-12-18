package controlstore

import (
	"slices"
	"strings"
	"testing"
)

func TestExactProfileSets(t *testing.T) {
	for mask := 1; mask < 64; mask++ {
		var list []string
		for i, v := range connectionOrder {
			if mask&(1<<i) != 0 {
				list = append(list, v)
			}
		}
		want := "only:" + strings.Join(list, ",")
		slices.Reverse(list)
		got, err := ProfileProtocols("only:" + strings.Join(list, ","))
		if err != nil || got != want {
			t.Fatalf("%d: got %s, expected %s (%v)", mask, got, want, err)
		}
	}
	for _, raw := range []string{"only:", "only:,ws", "only:tcp,", "only:ws,ws", "only:vless", "only:tcp, anytls", "only:unknown", "future", "Only:tcp"} {
		if _, err := ProfileProtocols(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	for _, raw := range []string{"", "mixed", "vless", "vless-hysteria2", "vless-anytls", "vless-trojan"} {
		if _, explicit, err := SelectedConnections(raw); explicit || err != nil {
			t.Errorf("legacy preset %q", raw)
		}
	}
}
