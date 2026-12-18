package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"aravpn/core/policy"
	"aravpn/core/schema"
	"aravpn/internal/i18n"
)

const presetEndpoint = "/api/v1/policy/presets"

// Only the explicit set-link action changes panel state.
// Authentication and redirect handling are shared with the ingress client.
func readControlView(g *globals, lang i18n.Lang, path string, body, view any) int {
	bad := func(code, detail string) int {
		return fail(g, lang, code, "error."+code, map[string]any{"detail": detail}, nil)
	}
	if !ingressOriginOK(os.Getenv("ARA_CONTROL_URL")) {
		return bad(schema.CodeValidation, "ARA_CONTROL_URL (HTTPS / HTTP 127.0.0.1)")
	}
	token := os.Getenv("ARA_CONTROL_TOKEN")
	if strings.TrimSpace(token) == "" {
		return bad(schema.CodeAuth, "ARA_CONTROL_TOKEN")
	}
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	raw, status, err := controlCall(g, method, path, body)
	if err != nil {
		return bad(schema.CodeUnavailable, "ara-control")
	}
	switch status {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return bad(schema.CodeAuth, "ARA_CONTROL_TOKEN")
	case http.StatusBadRequest:
		return bad(schema.CodeValidation, path)
	case http.StatusConflict:
		return bad(schema.CodeConflict, path)
	default:
		return bad(schema.CodeUnavailable, "HTTP "+strconv.Itoa(status))
	}
	if !json.Valid(raw) || (len(token) >= 16 && bytes.Contains(raw, []byte(token))) {
		return bad(schema.CodeUnavailable, "ara-control JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	// Refuse to lose an unknown field from the operator's active policy.
	if path == "/api/v1/policy" {
		dec.DisallowUnknownFields()
	}
	if dec.Decode(view) != nil {
		return bad(schema.CodeUnavailable, "ara-control JSON")
	}
	return schema.ExitOK
}

func controlText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

type controlEvent struct {
	At      time.Time `json:"at"`
	Node    string    `json:"node"`
	Source  string    `json:"source"`
	Event   string    `json:"event"`
	State   string    `json:"state,omitempty"`
	Profile string    `json:"profile,omitempty"`
	ProbeMS *float64  `json:"probe_ms,omitempty"`
	Count   int64     `json:"count,omitempty"`
}

type eventLinkPermission struct {
	Peer    string `json:"peer"`
	Share   bool   `json:"share"`
	Receive bool   `json:"receive"`
	Origin  string `json:"origin"`
}

func validEventPermission(p eventLinkPermission) bool {
	if p.Peer == "" || strings.TrimSpace(p.Peer) != p.Peer || controlText(p.Peer) != p.Peer {
		return false
	}
	if !p.Receive {
		return p.Origin == ""
	}
	u, err := url.Parse(p.Origin)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Scheme != "https" || p.Origin != "https://"+u.Host || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if u.Port() != "" {
		port, err := strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return false
		}
	}
	return true
}

func cmdEventLinks(g *globals, tail []string, lang i18n.Lang) int {
	usage := func() int {
		return emitUsageError(g, fmt.Errorf("ara node-events links | set-link --peer ID --share true|false --receive true|false [--origin https://panel.example]"))
	}
	var change *eventLinkPermission
	if tail[0] == "set-link" {
		fs := flag.NewFlagSet("set-link", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		peer, share, receive, origin := ingressOption(fs, "peer", ""), ingressOption(fs, "share", ""), ingressOption(fs, "receive", ""), ingressOption(fs, "origin", "")
		if fs.Parse(tail[1:]) != nil || fs.NArg() != 0 || (*share != "true" && *share != "false") || (*receive != "true" && *receive != "false") || (*receive == "false" && *origin != "") {
			return usage()
		}
		change = &eventLinkPermission{Peer: *peer, Share: *share == "true", Receive: *receive == "true", Origin: strings.TrimSuffix(*origin, "/")}
		if !validEventPermission(*change) {
			return usage()
		}
	} else if len(tail) != 1 {
		return usage()
	}
	var view struct {
		Links []eventLinkPermission `json:"links"`
	}
	var body any
	if change != nil {
		body = *change
	}
	if rc := readControlView(g, lang, "/api/v1/panel/event-links", body, &view); rc != 0 {
		return rc
	}
	invalid := func() int {
		return fail(g, lang, schema.CodeUnavailable, "error."+schema.CodeUnavailable, map[string]any{"detail": "event-links JSON"}, nil)
	}
	if view.Links == nil || change != nil && !slices.Contains(view.Links, *change) {
		return invalid()
	}
	seen := map[string]bool{}
	for _, p := range view.Links {
		if !validEventPermission(p) || seen[p.Peer] {
			return invalid()
		}
		seen[p.Peer] = true
	}
	if g.json {
		return okJSON(g, view)
	}
	if lang == i18n.RU {
		fmt.Printf("Связанные панели · %d\n", len(view.Links))
	} else {
		fmt.Printf("Linked panels · %d\n", len(view.Links))
	}
	for _, p := range view.Links {
		fmt.Printf("%s  share=%t  receive=%t  %s\n", p.Peer, p.Share, p.Receive, p.Origin)
	}
	return schema.ExitOK
}

func cmdNodeEvents(g *globals, tail []string, lang i18n.Lang) int {
	if len(tail) > 0 && (tail[0] == "links" || tail[0] == "set-link") {
		return cmdEventLinks(g, tail, lang)
	}
	fs := flag.NewFlagSet("node-events", flag.ContinueOnError)
	peer := ingressOption(fs, "peer", "")
	fs.SetOutput(io.Discard)
	node, src, limit := ingressOption(fs, "node", ""), ingressOption(fs, "source", ""), ingressOption(fs, "limit", "")
	usage := func() int {
		return emitUsageError(g, fmt.Errorf("ara node-events [--peer ID] [--node ID] [--source edge|adapter|report] [--limit N]"))
	}
	if fs.Parse(tail) != nil || fs.NArg() != 0 || !slices.Contains([]string{"", "edge", "adapter", "report"}, *src) {
		return usage()
	}
	count := 0
	if *limit != "" {
		var err error
		count, err = strconv.Atoi(*limit)
		if err != nil || count <= 0 {
			return usage()
		}
	}
	var view struct {
		Events    json.RawMessage `json:"events"`
		Peer      string          `json:"peer"`
		Recipient string          `json:"recipient"`
		At        int64           `json:"at"`
	}
	path := "/api/v1/node-events"
	if *peer != "" {
		if !validEventPermission(eventLinkPermission{Peer: *peer}) {
			return usage()
		}
		path = "/api/v1/panel/events?peer=" + url.QueryEscape(*peer)
	}
	if rc := readControlView(g, lang, path, nil, &view); rc != 0 {
		return rc
	}
	var events []controlEvent
	if json.Unmarshal(view.Events, &events) != nil || events == nil || (*peer != "" && (view.Peer != *peer || view.Recipient == "" || view.At <= 0 || len(events) > 128)) {
		return fail(g, lang, schema.CodeUnavailable, "error."+schema.CodeUnavailable, map[string]any{"detail": "node-events JSON"}, nil)
	}
	out := []controlEvent{}
	for _, event := range events {
		if *node != "" && event.Node != *node || *src != "" && event.Source != *src {
			continue
		}
		out = append(out, event)
	}
	slices.SortStableFunc(out, func(a, b controlEvent) int { return b.At.Compare(a.At) })
	if count > 0 && len(out) > count {
		out = out[:count]
	}
	if g.json {
		data := map[string]any{"events": out, "count": len(out)}
		if *peer != "" {
			data["peer"], data["recipient"], data["at"] = view.Peer, view.Recipient, view.At
		}
		return okJSON(g, data)
	}
	if *peer != "" {
		fmt.Printf("%s → %s  %s\n", controlText(view.Peer), controlText(view.Recipient), time.Unix(view.At, 0).UTC().Format(time.RFC3339))
	}
	if lang == i18n.RU {
		fmt.Printf("События узлов · %d\n", len(out))
	} else {
		fmt.Printf("Node events · %d\n", len(out))
	}
	for _, e := range out {
		fmt.Printf("%s  %s  %s  %s  %s", e.At.Format(time.RFC3339), controlText(e.Node), controlText(e.Source), controlText(e.Event), controlText(e.State))
		if e.Profile != "" {
			fmt.Printf("  %s", controlText(e.Profile))
		}
		if e.ProbeMS != nil {
			fmt.Printf("  %.2f ms", *e.ProbeMS)
		}
		if e.Count != 0 {
			fmt.Printf("  ×%d", e.Count)
		}
		fmt.Println()
	}
	return schema.ExitOK
}

type controlPreset struct {
	ID          string        `json:"id"`
	Title       string        `json:"title"`
	Pack        string        `json:"pack"`
	Action      policy.Action `json:"action"`
	Optional    bool          `json:"optional"`
	Strict      bool          `json:"strict_foreign,omitempty"`
	Suffix      []string      `json:"suffix,omitempty"`
	Exact       []string      `json:"exact,omitempty"`
	ExtraSuffix []string      `json:"extra_suffix,omitempty"`
	ExtraExact  []string      `json:"extra_exact,omitempty"`
	CIDR        []string      `json:"cidr,omitempty"`
	Examples    []string      `json:"examples,omitempty"`
}

// Require every named pack and ID to resolve. A typo cannot silently
// result in a partial draft. Catalog order determines evaluation order.
func selectControlPresets(all []controlPreset, packs, ids string) ([]controlPreset, bool) {
	terms := func(s string) map[string]bool {
		m := map[string]bool{}
		if s != "" {
			for _, term := range strings.Split(s, ",") {
				m[strings.TrimSpace(term)] = false
			}
		}
		return m
	}
	tags, wanted := terms(packs), terms(ids)
	seen := map[string]bool{}
	var out []controlPreset
	for _, p := range all {
		if p.ID == "" || seen[p.ID] || !p.Action.Valid() {
			return nil, false
		}
		seen[p.ID] = true
		selected := packs == "" && ids == ""
		if _, ok := wanted[p.ID]; ok {
			wanted[p.ID] = true
			selected = true
		}
		for _, tag := range strings.Fields(p.Pack) {
			if _, ok := tags[tag]; ok {
				tags[tag] = true
				selected = true
			}
		}
		if selected {
			out = append(out, p)
		}
	}
	for _, m := range []map[string]bool{tags, wanted} {
		for _, ok := range m {
			if !ok {
				return nil, false
			}
		}
	}
	return out, len(out) > 0
}

func savePolicyDraft(path string, p policy.Policy) error {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(append(data, '\n')); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func validPolicyExtension(previous, next policy.Policy) bool {
	if next.Validate() != nil || len(next.Rules) < len(previous.Rules) {
		return false
	}
	if len(previous.Rules) > 0 && !reflect.DeepEqual(previous.Rules, next.Rules[:len(previous.Rules)]) {
		return false
	}
	previous.Rules, next.Rules = nil, nil
	return reflect.DeepEqual(previous, next)
}

func cmdPresets(g *globals, tail []string, lang i18n.Lang) int {
	usage := func() int {
		return emitUsageError(g, fmt.Errorf("ara presets list [--pack NAME] | draft [--pack NAME,...] [--ids ID,...] --output FILE"))
	}
	if len(tail) == 0 {
		return usage()
	}
	fs := flag.NewFlagSet("presets", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	packs, ids, output := ingressOption(fs, "pack", ""), ingressOption(fs, "ids", ""), ingressOption(fs, "output", "")
	if fs.Parse(tail[1:]) != nil || fs.NArg() != 0 {
		return usage()
	}
	switch tail[0] {
	case "draft", "plan":
		if *output == "" || *output == "-" || (*packs == "" && *ids == "") {
			return usage()
		}
		if _, err := os.Lstat(*output); !os.IsNotExist(err) {
			return emitUsageError(g, fmt.Errorf("--output requires a new file / нужен новый файл"))
		}
	case "list":
		if *output != "" {
			return usage()
		}
	default:
		return usage()
	}
	var catalog struct {
		Presets []controlPreset `json:"presets"`
	}
	if rc := readControlView(g, lang, presetEndpoint, nil, &catalog); rc != 0 {
		return rc
	}
	selected, ok := selectControlPresets(catalog.Presets, *packs, *ids)
	if !ok {
		return emitUsageError(g, fmt.Errorf("unknown pack or preset / неизвестный пакет или пресет"))
	}
	if tail[0] == "list" {
		if g.json {
			return okJSON(g, map[string]any{"presets": selected, "count": len(selected)})
		}
		for _, p := range selected {
			fmt.Printf("%-22s %-14s %s  [%s]\n", controlText(p.ID), p.Action, controlText(p.Title), controlText(p.Pack))
		}
		return schema.ExitOK
	}
	var active policy.Policy
	if rc := readControlView(g, lang, "/api/v1/policy", nil, &active); rc != 0 {
		return rc
	}
	invalid := func() int {
		return fail(g, lang, schema.CodePolicyInvalid, "error."+schema.CodePolicyInvalid, map[string]any{"detail": "ara-control policy"}, nil)
	}
	if active.Validate() != nil {
		return invalid()
	}
	names := make([]string, 0, len(selected))
	for _, p := range selected {
		names = append(names, p.ID)
	}
	var draft struct {
		Candidate policy.Policy `json:"candidate"`
		Added     []string      `json:"added"`
		Existing  []string      `json:"existing"`
	}
	if rc := readControlView(g, lang, presetEndpoint, map[string]any{"candidate": active, "selected": names}, &draft); rc != 0 {
		return rc
	}
	if !validPolicyExtension(active, draft.Candidate) {
		return invalid()
	}
	if err := savePolicyDraft(*output, draft.Candidate); err != nil {
		return fail(g, lang, schema.CodeValidation, "error."+schema.CodeValidation, map[string]any{"detail": "--output"}, nil)
	}
	if g.json {
		return okJSON(g, map[string]any{"output": *output, "published": false, "revision": active.Revision, "rules": len(draft.Candidate.Rules), "selected": names, "added": draft.Added, "existing": draft.Existing})
	}
	if lang == i18n.RU {
		fmt.Printf("Черновик сохранён в %q. Правил %d, ревизия %d. Публикации не было.\n", *output, len(draft.Candidate.Rules), active.Revision)
	} else {
		fmt.Printf("Draft saved to %q. %d rules, revision %d. Nothing published.\n", *output, len(draft.Candidate.Rules), active.Revision)
	}
	return schema.ExitOK
}
