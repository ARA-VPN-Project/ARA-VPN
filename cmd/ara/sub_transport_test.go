package main

import "testing"

func TestSubscriptionTransportCLI(t *testing.T) {
	x, err := parseSubProfiles([]string{"policy:ru/both+mixed", "transit:nl:ru/ws", "direct:se/tcp", "direct:se@home"})
	if err != nil || len(x) != 4 || x[0].Transport != "both" || x[0].Protocols != "mixed" || x[1].Transport != "ws" || x[1].EdgeNodeID != "ru" || x[2].Transport != "tcp" || x[3].Transport != "" || x[3].NodeID != "se@home" {
		t.Fatal("CLI choice", err)
	}
	dual, err := parseSubProfiles([]string{"policy:ru/tcp-reality+vless"})
	if err != nil || len(dual) != 1 || dual[0].Transport != "tcp-reality" || dual[0].Protocols != "vless" {
		t.Fatal("cannot extend the existing TCP route", err)
	}
	for _, bad := range []string{"direct:test/", "direct:test/ws+bad", "policy:ru/grpc", "transit:nl:ru/ws/ws"} {
		if _, err := parseSubProfiles([]string{bad}); err == nil {
			t.Error("wrongly accepted", bad)
		}
	}
}

func TestSubscriptionTransportOnly(t *testing.T) {
	x, err := parseSubProfiles([]string{"policy:ru/only:anytls,hysteria2", "transit:nl:ru/only:reality,ws,trojan"})
	if err != nil || len(x) != 2 || x[0].Protocols != "only:hysteria2,anytls" || x[1].Protocols != "only:ws,reality,trojan" || x[1].EdgeNodeID != "ru" {
		t.Fatal("CLI only", err)
	}
	for _, arg := range []string{"only:", "only:anytls+mixed", "only:trojan,trojan", "ws+only:tcp"} {
		if _, err := parseSubProfiles([]string{"policy:ru/" + arg}); err == nil {
			t.Error("wrongly accepted", arg)
		}
	}
}
