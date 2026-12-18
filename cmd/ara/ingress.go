package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"aravpn/core/schema"
	"aravpn/core/transportprofile"
	"aravpn/internal/accesshub"
	"aravpn/internal/i18n"
)

const ingressAPI = "/api/v1/client-transports"
const ingressUsage = "ara ingress status | exits | plan --protocols trojan,anytls,hysteria2,reality|none [--base 30443] [--reality-site local|google|microsoft|apple|random] [--output FILE] | apply --plan-file FILE [--expected-hash HASH]"

type ingressPlan struct {
	Settings accesshub.Settings `json:"settings"`
	Hash     string             `json:"plan_hash,omitempty"`
	Expires  int64              `json:"expires,omitempty"`
}

func (p ingressPlan) valid() bool {
	_, err := hex.DecodeString(p.Hash)
	return p.Settings.Valid() && len(p.Hash) == 64 && err == nil && p.Expires > 0
}

func ingressSettings(protocols string, base int) (accesshub.Settings, bool) {
	s := accesshub.Settings{Base: base}
	if protocols != "none" {
		for _, name := range strings.Split(protocols, ",") {
			var enabled *bool
			switch strings.TrimSpace(name) {
			case "trojan":
				enabled = &s.Trojan
			case "anytls":
				enabled = &s.AnyTLS
			case "hysteria2":
				enabled = &s.Hysteria2
			case "reality":
				enabled = &s.Reality
			default:
				return s, false
			}
			if *enabled {
				return s, false
			}
			*enabled = true
		}
	}
	return s, s.Valid()
}

// controlCall already disables redirects. Never send a bearer token over
// cleartext to a remote host, or allow credentials in the control URL.
func ingressOriginOK(base string) bool {
	// controlCall defaults to 127.0.0.1.
	if base == "" {
		return true
	}
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(base, "?#") {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback())
}

// A duplicated option or an empty shell variable must not silently
// override the file or expected hash reviewed by the operator.
func ingressOption(fs *flag.FlagSet, name, fallback string) *string {
	value, seen := fallback, false
	fs.Func(name, "", func(s string) error {
		if seen || s == "" {
			return fmt.Errorf("--%s", name)
		}
		seen, value = true, s
		return nil
	})
	return &value
}

// Accept either --output or the complete --json envelope. Decode to a
// typed plan before posting so a local file cannot add arbitrary fields.
func readIngressPlan(path string) (p ingressPlan, ok bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return p, false
	}
	f, err := os.Open(path)
	if err != nil {
		return p, false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(raw) > 4096 {
		return p, false
	}
	var env struct {
		Version string          `json:"api_version"`
		OK      bool            `json:"ok"`
		Data    json.RawMessage `json:"data"`
	}
	if json.Unmarshal(raw, &env) != nil {
		return p, false
	}
	if env.Version != "" {
		if env.Version != schema.APIVersion || !env.OK {
			return p, false
		}
		raw = env.Data
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil {
		return p, false
	}
	return p, p.valid()
}

func saveIngressPlan(path string, p ingressPlan) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(p); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func cmdIngress(g *globals, tail []string, lang i18n.Lang) int {
	bad := func(code, detail string) int {
		return fail(g, lang, code, "error."+code, map[string]any{"detail": detail}, nil)
	}
	usage := func() int { return bad(schema.CodeValidation, ingressUsage) }
	if len(tail) == 0 {
		return usage()
	}
	action := tail[0]
	fs := flag.NewFlagSet("ingress", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	method, path, want := http.MethodGet, ingressAPI, http.StatusOK
	var body any
	var output *string
	switch action {
	case "status", "exits":
		if len(tail) != 1 {
			return usage()
		}
		if action == "exits" {
			path = "/api/v1/observed-exits"
		}
	case "plan":
		protocols := ingressOption(fs, "protocols", "")
		base := ingressOption(fs, "base", "30443")
		site := ingressOption(fs, "reality-site", "")
		output = ingressOption(fs, "output", "")
		if fs.Parse(tail[1:]) != nil || fs.NArg() != 0 {
			return usage()
		}
		port, err := strconv.Atoi(*base)
		s, ok := ingressSettings(*protocols, port)
		if err != nil || !ok {
			return usage()
		}
		if *site != "" {
			if !s.Reality {
				return usage()
			}
			s.RealitySite = *site
			if *site == "random" {
				s.RealitySite, err = transportprofile.PickRealitySite()
				if err != nil {
					return bad(schema.CodeUnavailable, "--reality-site")
				}
			}
			if !s.Valid() {
				return usage()
			}
		}
		body = ingressPlan{Settings: s}
		method = http.MethodPost
	case "apply":
		file := ingressOption(fs, "plan-file", "")
		hash := ingressOption(fs, "expected-hash", "")
		if fs.Parse(tail[1:]) != nil || fs.NArg() != 0 || *file == "" {
			return usage()
		}
		p, ok := readIngressPlan(*file)
		if !ok {
			return bad(schema.CodeValidation, "--plan-file")
		}
		if *hash != "" && p.Hash != *hash {
			return bad(schema.CodePlanStale, "--expected-hash")
		}
		if p.Expires <= time.Now().Unix() {
			return fail(g, lang, schema.CodePlanExpired, "error."+schema.CodePlanExpired, map[string]any{"expires_at": time.Unix(p.Expires, 0).UTC().Format(time.RFC3339)}, nil)
		}
		body = p
		method, want = http.MethodPost, http.StatusAccepted
	default:
		return usage()
	}
	if !ingressOriginOK(os.Getenv("ARA_CONTROL_URL")) {
		return bad(schema.CodeValidation, "ARA_CONTROL_URL (HTTPS / HTTP 127.0.0.1)")
	}
	if strings.TrimSpace(os.Getenv("ARA_CONTROL_TOKEN")) == "" {
		return bad(schema.CodeAuth, "ARA_CONTROL_TOKEN")
	}
	raw, status, err := controlCall(g, method, path, body)
	if err != nil {
		return bad(schema.CodeUnavailable, "ara-control")
	}
	if status != want {
		switch status {
		case http.StatusUnauthorized, http.StatusForbidden:
			return bad(schema.CodeAuth, "ARA_CONTROL_TOKEN")
		case http.StatusConflict:
			if strings.TrimSpace(string(raw)) == "STALE_PLAN" {
				return bad(schema.CodePlanStale, "ara ingress plan")
			}
			var issue struct {
				Error string `json:"error"`
			}
			if json.Unmarshal(raw, &issue) == nil && len(issue.Error) < 1024 && strings.HasPrefix(issue.Error, "PORT_CONFLICT: ") &&
				strings.IndexFunc(issue.Error, unicode.IsControl) < 0 && !strings.Contains(issue.Error, os.Getenv("ARA_CONTROL_TOKEN")) {
				detail := strings.TrimPrefix(issue.Error, "PORT_CONFLICT: ")
				if ru, en, ok := strings.Cut(detail, " / "); ok {
					detail = ru
					if lang != i18n.RU {
						detail = en
					}
				}
				return bad(schema.CodePortConflict, detail)
			}
			return bad(schema.CodeConflict, "ara ingress status")
		case http.StatusBadRequest:
			return bad(schema.CodeValidation, "ara ingress plan")
		default:
			return bad(schema.CodeUnavailable, "HTTP "+strconv.Itoa(status))
		}
	}
	invalid := func() int { return bad(schema.CodeUnavailable, "ara-control JSON") }
	switch action {
	case "plan":
		var p ingressPlan
		if json.Unmarshal(raw, &p) != nil || !p.valid() || p.Settings != body.(ingressPlan).Settings || p.Expires <= time.Now().Unix() {
			return invalid()
		}
		if *output != "" && saveIngressPlan(*output, p) != nil {
			return bad(schema.CodeValidation, "--output")
		}
		if g.json {
			return okJSON(g, p)
		}
		fmt.Println(i18n.T(lang, "ingress.plan", map[string]any{"hash": p.Hash, "expires": time.Unix(p.Expires, 0).UTC().Format(time.RFC3339)}))
		fmt.Println(string(mustJSON(p.Settings)))
	case "apply":
		var ack struct {
			State string `json:"state"`
		}
		if json.Unmarshal(raw, &ack) != nil || ack.State != "pending" {
			return invalid()
		}
		if g.json {
			return okJSON(g, ack)
		}
		fmt.Println(i18n.T(lang, "ingress.pending", nil))
	case "status":
		var st accesshub.Status
		if json.Unmarshal(raw, &st) != nil || st.State == "" {
			return invalid()
		}
		if g.json {
			return okJSON(g, st)
		}
		fmt.Println(i18n.T(lang, "ingress.status", map[string]any{"state": st.State, "base": st.Current.Base, "trojan": st.Trojan}))
		if st.Current.Reality {
			site, err := transportprofile.RealitySite(st.Current.RealitySite)
			if err != nil {
				return invalid()
			}
			if site == "" {
				site = st.OwnSNI
			}
			if site != "" {
				fmt.Println("REALITY SNI", site)
			}
		}
		for _, port := range st.TLS {
			fmt.Printf("TLS/TCP %d", port)
			if v := st.Reality[port]; v > 0 {
				fmt.Printf("  REALITY/TCP %d", v)
			}
			if v := st.AnyTLS[port]; v > 0 {
				fmt.Printf("  AnyTLS/TCP %d", v)
			}
			if st.Hysteria[port] {
				fmt.Printf("  Hysteria2/UDP %d", port)
			}
			fmt.Println()
		}
	case "exits":
		var view struct {
			Fresh *bool `json:"fresh"`
			Nodes []struct {
				ID      string   `json:"id"`
				State   string   `json:"state"`
				RTT     *float64 `json:"probe_ms"`
				Transit *struct {
					Active   string `json:"active"`
					Reason   string `json:"reason"`
					Adapters []struct {
						Profile string   `json:"profile_id"`
						State   string   `json:"state"`
						RTT     *float64 `json:"probe_ms"`
					} `json:"adapters"`
				} `json:"transit"`
			} `json:"nodes"`
		}
		if json.Unmarshal(raw, &view) != nil || view.Fresh == nil {
			return invalid()
		}
		if g.json {
			return okJSON(g, raw)
		}
		if !*view.Fresh {
			fmt.Println(i18n.T(lang, "ingress.stale", nil))
			return schema.ExitOK
		}
		fmt.Println(i18n.T(lang, "ingress.exits", nil))
		for _, n := range view.Nodes {
			fmt.Printf("%q  %s  %s\n", n.ID, n.State, ingressRTT(n.RTT))
			if t := n.Transit; t != nil {
				fmt.Printf("  → %q (%s)\n", orDash(t.Active), t.Reason)
				for _, a := range t.Adapters {
					fmt.Printf("    %q  %s  %s\n", a.Profile, a.State, ingressRTT(a.RTT))
				}
			}
		}
	}
	return schema.ExitOK
}

func ingressRTT(ms *float64) string {
	if ms == nil {
		return "—"
	}
	return fmt.Sprintf("%.1f ms", *ms)
}
