package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aravpn/core/transportprofile"
	"aravpn/internal/controlstore"
	"aravpn/internal/service"
)

// The flag pins every *outer* listener and outbound, including a proposed
// replacement. It must leave the local SOCKS adapter and SNI untouched.
func TestTransitIPv6OnlyCLI(t *testing.T) {
	dir := t.TempDir()
	svc, err := service.New(service.StateDir{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	st, err := svc.OpenControlStore()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err = st.AddNode("edge", "RU", "ru", 1); err != nil {
		t.Fatal(err)
	}
	if _, err = st.AddNode("exit", "NL", "foreign", 1); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, proto := range []string{"trojan", "hysteria2", "vless"} {
		input := service.TransitProfileInput{NodeID: "exit", Protocol: proto, Security: "tls", GenerateSecret: true, TLS: transportprofile.TLS{ServerName: "exit.example"}}
		if proto == "vless" {
			input.Security = "reality"
			input.TLS.RealityHandshakePort = 443
		}
		p, h, err := svc.TransitPlanAddProfile(input, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		result, err := svc.TransitApply(p.ID, h)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, result.Summary["profile"])
	}
	link, err := st.AddLinkWithOrder("edge", "exit", "", 1, nil, controlstore.TransportOrder{ProfileIDs: ids, Auto: true})
	if err != nil {
		t.Fatal(err)
	}
	base := []string{"--state-dir", dir, "node", "transport", "render", "--link", link.ID, "--ipv6-only", "--socks-port", "31172"}
	for _, host := range []string{"192.0.2.1:30443", "exit.example:30443", "[::ffff:192.0.2.1]:30443", "[::]:30443"} {
		invalid := filepath.Join(dir, "rejected")
		catalogOutput(t, false, append(base, "--endpoint", host, "--out", invalid, "--all-alternatives", "--server-cert", "/c.pem", "--server-key", "/k.pem")...)
		if _, err = os.Stat(invalid); !os.IsNotExist(err) {
			t.Fatal("invalid peer wrote staging files")
		}
	}
	for _, tc := range []struct {
		name  string
		args  []string
		pairs int
	}{
		{"default", []string{"--server-cert", "/c.pem", "--server-key", "/k.pem"}, 1},
		{"candidate", []string{"--profile-id", ids[2]}, 1},
		{"all", []string{"--all-alternatives", "--server-cert", "/c.pem", "--server-key", "/k.pem"}, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append(base, "--endpoint", "[2001:db8::10]:30443", "--out", filepath.Join(dir, tc.name))
			result := catalogOutput(t, true, append(args, tc.args...)...)
			var env struct {
				Data struct {
					Files    []string `json:"files"`
					IPv6Only bool     `json:"ipv6_only"`
				} `json:"data"`
			}
			if json.Unmarshal([]byte(result), &env) != nil || !env.Data.IPv6Only || len(env.Data.Files)/2 != tc.pairs || strings.Contains(result, "private_key") {
				t.Fatal("bad render response")
			}
			for i, path := range env.Data.Files[:tc.pairs*2] {
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var cfg struct {
					Inbounds  []map[string]any
					Outbounds []map[string]any
				}
				if json.Unmarshal(data, &cfg) != nil || len(cfg.Inbounds) != 1 || len(cfg.Outbounds) != 1 {
					t.Fatal("invalid config")
				}
				hop := cfg.Inbounds[0]
				if i%2 == 0 {
					if hop["listen"] != "127.0.0.1" {
						t.Fatal("local SOCKS listener changed")
					}
					hop = cfg.Outbounds[0]
					if hop["server"] != "2001:db8::10" {
						t.Fatal("outbound not pinned")
					}
				} else if hop["listen"] != "2001:db8::10" {
					t.Fatal("listener not pinned")
				}
				tls := hop["tls"].(map[string]any)
				if tls["server_name"] != "exit.example" {
					t.Fatal("SNI changed")
				}
				if i%2 == 1 && tls["reality"] != nil && tls["reality"].(map[string]any)["handshake"].(map[string]any)["server"] != "2001:db8::10" {
					t.Fatal("REALITY handshake not pinned")
				}
			}
		})
	}
	if current, err := st.GetLink(link.ID); err != nil || !link.SameSelection(current) {
		t.Fatal("render changed link")
	}
}
