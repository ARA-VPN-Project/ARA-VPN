package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"aravpn/core/schema"
	"aravpn/internal/i18n"
)

func TestIngressRealitySite(t *testing.T) {
	var got string
	mockIngress(t, func(r *http.Request) *http.Response {
		if r.URL.String() != "https://control.example"+ingressAPI {
			t.Fatal("plan sent to wrong origin")
		}
		var p ingressPlan
		if json.NewDecoder(r.Body).Decode(&p) != nil {
			t.Fatal("body")
		}
		got = p.Settings.RealitySite
		p.Hash, p.Expires = strings.Repeat("12", 32), time.Now().Unix()+120
		return ingressReply(200, string(mustJSON(p)))
	})
	for _, name := range []string{"local", "google", "microsoft", "apple", "random"} {
		ingressOutput(t, i18n.EN, true, 0, "plan", "--protocols", "reality", "--reality-site", name)
		if name == "random" {
			if got != "google" && got != "microsoft" && got != "apple" {
				t.Fatal("random not resolved before submitting plan")
			}
		} else if got != name {
			t.Fatal("site changed")
		}
	}
	ingressOutput(t, i18n.EN, true, 2, "plan", "--protocols", "trojan", "--reality-site", "google")
	ingressOutput(t, i18n.EN, true, 2, "plan", "--protocols", "reality", "--reality-site", "example.invalid")
}

func TestIngressPortConflictLocalization(t *testing.T) {
	mockIngress(t, func(r *http.Request) *http.Response {
		return ingressReply(409, `{"error":"PORT_CONFLICT: Порт занят / Port in use"}`)
	})
	for lang, want := range map[i18n.Lang]string{i18n.RU: "Порт занят", i18n.EN: "Port in use"} {
		out := ingressOutput(t, lang, true, schema.ExitCodeFor(schema.CodePortConflict), "plan", "--protocols", "reality")
		if !strings.Contains(out, schema.CodePortConflict) || !strings.Contains(out, want) {
			t.Fatal("missing port conflict detail")
		}
	}
}
