package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"aravpn/internal/service"
)

const nodeHistoryLimit = 512

var reportID = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")
var reportSecret = regexp.MustCompile("^[a-f0-9]{64}$")

type nodeEvent struct {
	At      time.Time `json:"at"`
	Node    string    `json:"node"`
	Source  string    `json:"source"`
	Event   string    `json:"event"`
	State   string    `json:"state"`
	Profile string    `json:"profile,omitempty"`
	Probe   *float64  `json:"probe_ms,omitempty"`
	Count   int       `json:"count,omitempty"`
}
type reportReceipt struct {
	Restarts int       `json:"restarts"`
	At       time.Time `json:"at"`
	Received time.Time `json:"received"`
	State    string    `json:"state"`
}
type nodeHistory struct {
	Events  []nodeEvent              `json:"events"`
	Reports map[string]reportReceipt `json:"reports"`
	Paths   map[string]string        `json:"paths"`
}
type nodeEventLog struct {
	sync.Mutex
	window   time.Time
	attempts int
}

func (h *nodeHistory) add(e nodeEvent) {
	h.Events = append(h.Events, e)
	if len(h.Events) > nodeHistoryLimit {
		h.Events = h.Events[len(h.Events)-nodeHistoryLimit:]
	}
}

// Read only small regular files from operator-controlled directories.
// A failed write never advances the durable replay or transition state.
func privateNodeData(path string, max int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 || fi.Size() > max {
		return nil, os.ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(fi, opened) || opened.Mode().Perm() != 0600 {
		return nil, os.ErrInvalid
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, os.ErrInvalid
	}
	return b, nil
}
func (s *server) loadNodeHistory() (*nodeHistory, error) {
	h := &nodeHistory{Events: []nodeEvent{}, Reports: map[string]reportReceipt{}, Paths: map[string]string{}}
	b, err := privateNodeData(filepath.Join(s.stateDir, "node-events.json"), 1<<20)
	if os.IsNotExist(err) {
		return h, nil
	}
	if err != nil || json.Unmarshal(b, h) != nil || h.Reports == nil || h.Paths == nil || len(h.Events) > nodeHistoryLimit {
		return nil, os.ErrInvalid
	}
	return h, nil
}
func (s *server) saveNodeHistory(h *nodeHistory) error {
	data, err := json.Marshal(h)
	if err != nil || len(data) > 1<<20 {
		return os.ErrInvalid
	}
	return service.DurableFileWrite(filepath.Join(s.stateDir, "node-events.json"), data)
}

func (s *server) handleNodeEvents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "GET" {
		w.WriteHeader(405)
		return
	}
	s.nodeLog.Lock()
	h, err := s.loadNodeHistory()
	s.nodeLog.Unlock()
	if err != nil {
		http.Error(w, "HISTORY_UNAVAILABLE", 503)
		return
	}
	for i, j := 0, len(h.Events)-1; i < j; i, j = i+1, j-1 {
		h.Events[i], h.Events[j] = h.Events[j], h.Events[i]
	}
	writeJSON(w, 200, map[string]any{"events": h.Events, "reports": h.Reports, "capacity": nodeHistoryLimit})
}

func (s *server) observeNodeEvents(ctx context.Context) {
	if s.edgeStatusPath == "" && os.Getenv("ARA_EXIT_REPORT_KEYS") == "" {
		return
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		if err := s.pollNodeEvents(time.Now().UTC()); err != nil {
			log.Print("node event history unavailable")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (s *server) pollNodeEvents(now time.Time) error {
	view, obsErr := readEdgeObservation(s.edgeStatusPath, now)
	s.nodeLog.Lock()
	defer s.nodeLog.Unlock()
	h, err := s.loadNodeHistory()
	if err != nil {
		return err
	}
	changed := false
	seen := map[string]bool{}
	transition := func(key, value string, ev nodeEvent) {
		seen[key] = true
		old, known := h.Paths[key]
		if known && old == value {
			return
		}
		h.Paths[key] = value
		if ev.State == "stale" {
			ev.Event = "stale"
		} else if known && ev.State == "healthy" && ev.Event == "state" {
			ev.Event = "recovery"
		}
		ev.At = now
		h.add(ev)
		changed = true
	}
	state := func(name string, at time.Time) string {
		if now.Sub(at) > 15*time.Second || at.After(now.Add(time.Second)) {
			return "stale"
		}
		switch name {
		case "healthy", "down", "suspect", "unknown", "quarantined", "recovering":
			return name
		}
		return "unknown"
	}
	if obsErr == nil {
		for _, n := range view.Nodes {
			if n.Role != "foreign" || !reportID.MatchString(n.ID) || len(seen) >= 1024 {
				continue
			}
			st := state(n.State, n.ProbeAt)
			probe := n.RTT
			if st == "stale" {
				probe = nil
			}
			transition(n.ID, st, nodeEvent{Node: n.ID, Source: "edge", Event: "state", State: st, Probe: probe})
			tr := n.Transit
			if tr == nil {
				continue
			}
			for i, a := range tr.Adapters {
				if i >= 8 || !reportID.MatchString(a.Profile) {
					continue
				}
				status := state(a.State, a.ProbeAt)
				ms := a.RTT
				if status == "stale" {
					ms = nil
				}
				transition(n.ID+":"+a.Profile, status, nodeEvent{Node: n.ID, Profile: a.Profile, Source: "adapter", Event: "state", State: status, Probe: ms})
			}
			active := tr.Active
			if !reportID.MatchString(active) || st != "healthy" {
				active = ""
			}
			event := "active"
			if active != "" && tr.Auto && active != tr.Preferred {
				event = "failover"
			} else if prev := h.Paths[n.ID+":"]; tr.Auto && prev != "" && prev != active && active == tr.Preferred {
				event = "recovery"
			}
			transition(n.ID+":", active, nodeEvent{Node: n.ID, Profile: active, Source: "edge", Event: event, State: st, Probe: probe})
		}
	}
	for k, v := range h.Paths {
		if seen[k] {
			continue
		}
		id, p, adapter := strings.Cut(k, ":")
		if v != "stale" && (!adapter || p != "") {
			source := "edge"
			if adapter {
				source = "adapter"
			}
			h.add(nodeEvent{At: now, Node: id, Source: source, Profile: p, Event: "stale", State: "stale"})
		}
		if obsErr != nil && (!adapter || p != "") {
			if v == "stale" {
				continue
			}
			h.Paths[k] = "stale"
		} else {
			delete(h.Paths, k)
		}
		changed = true
	}
	for node, last := range h.Reports {
		if now.Sub(last.Received) > 90*time.Second && last.State != "stale" {
			last.State = "stale"
			h.Reports[node] = last
			h.add(nodeEvent{At: now, Node: node, Source: "report", State: "stale", Event: "stale"})
			changed = true
		}
	}
	if changed {
		return s.saveNodeHistory(h)
	}
	return nil
}

// Strict scalar-only wire contract, no payload strings beyond ID, time
// and allowlisted unit state. Reject duplicate keys and trailing values.
type nodeReport struct {
	Node                       string
	At                         time.Time
	State                      string
	Errors, Warnings, Restarts int
}

func decodeNodeReport(r io.Reader) (nodeReport, bool) {
	var p nodeReport
	fields := map[string]any{"node": &p.Node, "at": &p.At, "state": &p.State, "errors": &p.Errors, "warnings": &p.Warnings, "restarts": &p.Restarts}
	d := json.NewDecoder(r)
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return p, false
	}
	for d.More() {
		key, err := d.Token()
		name, _ := key.(string)
		var raw json.RawMessage
		if err != nil || fields[name] == nil || d.Decode(&raw) != nil || bytes.Equal(raw, []byte("null")) || json.Unmarshal(raw, fields[name]) != nil {
			return p, false
		}
		delete(fields, name)
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') || len(fields) != 0 || d.Decode(new(any)) != io.EOF {
		return p, false
	}
	switch p.State {
	case "active", "failed", "inactive", "unknown", "activating":
	default:
		return p, false
	}
	for _, n := range []int{p.Errors, p.Warnings, p.Restarts} {
		if n < 0 || n > 1000000 {
			return p, false
		}
	}
	return p, reportID.MatchString(p.Node)
}

func (s *server) validNodeToken(path, id, token string) bool {
	if !filepath.IsAbs(path) || !reportSecret.MatchString(token) {
		return false
	}
	b, err := privateNodeData(path, 64<<10)
	var keys map[string]string
	if err != nil || json.Unmarshal(b, &keys) != nil || len(keys) > 256 {
		return false
	}
	used := map[string]bool{}
	for name, key := range keys {
		if !reportID.MatchString(name) || !reportSecret.MatchString(key) || used[key] || key == s.token {
			return false
		}
		used[key] = true
	}
	return subtle.ConstantTimeCompare([]byte(keys[id]), []byte(token)) == 1
}
func (s *server) handleNodeReport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	path := os.Getenv("ARA_EXIT_REPORT_KEYS")
	if path == "" {
		w.WriteHeader(404)
		return
	}
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	if r.TLS == nil || r.URL.RawQuery != "" {
		w.WriteHeader(400)
		return
	}
	s.nodeLog.Lock()
	now := time.Now().UTC()
	if now.Sub(s.nodeLog.window) >= time.Second {
		s.nodeLog.window = now
		s.nodeLog.attempts = 0
	}
	s.nodeLog.attempts++
	limited := s.nodeLog.attempts > 64
	s.nodeLog.Unlock()
	if limited {
		w.WriteHeader(429)
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(r.Header.Values("Authorization")) != 1 || !reportSecret.MatchString(token) {
		w.WriteHeader(401)
		return
	}
	p, ok := decodeNodeReport(http.MaxBytesReader(w, r.Body, 1024))
	if !ok {
		w.WriteHeader(400)
		return
	}
	if !s.validNodeToken(path, p.Node, token) {
		w.WriteHeader(401)
		return
	}
	s.nodeLog.Lock()
	defer s.nodeLog.Unlock()
	now = time.Now().UTC()
	if now.Sub(p.At) > 90*time.Second || p.At.After(now.Add(15*time.Second)) {
		w.WriteHeader(400)
		return
	}
	h, err := s.loadNodeHistory()
	if err != nil {
		w.WriteHeader(503)
		return
	}
	last, exists := h.Reports[p.Node]
	if exists && (!p.At.After(last.At) || now.Sub(last.Received) < 10*time.Second) {
		w.WriteHeader(429)
		return
	}
	if !exists && len(h.Reports) >= 256 {
		oldest := ""
		for id, r := range h.Reports {
			if oldest == "" || r.Received.Before(h.Reports[oldest].Received) {
				oldest = id
			}
		}
		delete(h.Reports, oldest)
	}
	h.Reports[p.Node] = reportReceipt{At: p.At.UTC(), Received: now, State: p.State, Restarts: p.Restarts}
	// systemd NRestarts is cumulative. A service reset starts a new epoch.
	restarts := p.Restarts
	if !exists {
		restarts = 0
	} else if restarts >= last.Restarts {
		restarts -= last.Restarts
	}
	add := func(event string, count int) {
		h.add(nodeEvent{At: now, Node: p.Node, Source: "report", Event: event, State: p.State, Count: count})
	}
	if p.State != last.State {
		if exists && p.State == "active" {
			add("recovery", 0)
		} else {
			add("state", 0)
		}
	}
	for _, c := range []struct {
		name string
		n    int
	}{{"errors", p.Errors}, {"warnings", p.Warnings}, {"restarts", restarts}} {
		if c.n > 0 {
			add(c.name, c.n)
		}
	}
	if s.saveNodeHistory(h) != nil {
		w.WriteHeader(503)
		return
	}
	writeJSON(w, 202, map[string]bool{"accepted": true})
}
