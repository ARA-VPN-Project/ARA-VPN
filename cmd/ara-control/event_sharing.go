package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"aravpn/core/fedauth"
	"aravpn/internal/controlstore"
	"aravpn/internal/service"
)

// Permissions are independent from quota and topology exchange. Neither an
// existing link nor a new invitation grants automatic access to telemetry.
const eventExchangePath = "/api/fed/v1/node-events"

type eventPermission struct {
	Peer    string `json:"peer"`
	Share   bool   `json:"share"`
	Receive bool   `json:"receive"`
	Origin  string `json:"origin"`
}
type eventGrant struct {
	eventPermission
	Link string `json:"link"`
}
type eventSnapshot struct {
	Peer      string      `json:"peer"`
	Recipient string      `json:"recipient"`
	At        int64       `json:"at"`
	Events    []nodeEvent `json:"events"`
}
type signedEvents struct {
	Data      json.RawMessage `json:"data"`
	Signature string          `json:"signature"`
}

var eventGrantMu sync.Mutex

func eventOrigin(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		p, e := strconv.ParseUint(port, 10, 16)
		if e != nil || p == 0 {
			return false
		}
	}
	return u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Opaque == "" && raw == "https://"+u.Host && service.ValidateFedBase(raw) == nil
}
func (s *server) eventPermissions(update *eventPermission) ([]eventGrant, error) {
	eventGrantMu.Lock()
	defer eventGrantMu.Unlock()
	links, err := s.store.ListLinkedPanels()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(s.stateDir, "event-links.json")
	prev := map[string]eventGrant{}
	b, err := privateNodeData(path, 1<<20)
	if !os.IsNotExist(err) && (err != nil || json.Unmarshal(b, &prev) != nil) {
		return nil, os.ErrInvalid
	}
	next := map[string]eventGrant{}
	out := []eventGrant{}
	found := false
	for _, p := range links {
		if p.RevokedAt != nil || p.PanelID == s.panelIdent.PanelID {
			continue
		}
		fingerprint := fmt.Sprintf("%x", sha256.Sum256([]byte(p.PublicKey+"/"+p.LinkedAt.UTC().Format(time.RFC3339Nano))))
		g := prev[p.PanelID]
		if g.Link != fingerprint || g.Peer != p.PanelID {
			g = eventGrant{Link: fingerprint, eventPermission: eventPermission{Peer: p.PanelID}}
		}
		if update != nil && p.PanelID == update.Peer {
			if update.Receive && !eventOrigin(update.Origin) {
				return nil, os.ErrInvalid
			}
			g.eventPermission = *update
			if !g.Receive {
				g.Origin = ""
			}
			found = true
		}
		next[p.PanelID] = g
		out = append(out, g)
	}
	if update != nil {
		if !found {
			return nil, os.ErrNotExist
		}
		b, err := json.Marshal(next)
		if err != nil || len(b) > 1<<20 {
			return nil, os.ErrInvalid
		}
		if err = service.DurableFileWrite(path, b); err != nil {
			return nil, err
		}
	}
	return out, nil
}
func (s *server) eventAccess(peer string) (eventGrant, bool) {
	grants, err := s.eventPermissions(nil)
	if err == nil {
		for _, g := range grants {
			if g.Peer == peer {
				return g, true
			}
		}
	}
	return eventGrant{}, false
}
func (s *server) handleEventLinks(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var request *eventPermission
	switch r.Method {
	case "GET":
	case "POST":
		var p eventPermission
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		d.DisallowUnknownFields()
		if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF || p.Peer == "" {
			w.WriteHeader(400)
			return
		}
		p.Origin = strings.TrimSuffix(strings.TrimSpace(p.Origin), "/")
		request = &p
	default:
		w.WriteHeader(405)
		return
	}
	grants, err := s.eventPermissions(request)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": "INVALID_EVENT_LINK"})
		return
	}
	if request != nil && s.audit != nil {
		s.audit.Append(controlstore.AuditEntry{Actor: "operator", Action: "fed.events.permissions", ObjectID: request.Peer, Result: "ok", Detail: fmt.Sprintf("share=%t receive=%t", request.Share, request.Receive)})
	}
	view := []eventPermission{}
	for _, g := range grants {
		view = append(view, g.eventPermission)
	}
	writeJSON(w, 200, map[string]any{"links": view})
}

// Pull only the local history. Peer data never enters the local journal,
// preventing indirect disclosure and duplication between multiple panels.
func (s *server) handleSharedEvents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "POST" || r.TLS == nil {
		w.WriteHeader(403)
		return
	}
	b := readBody(w, r, 1024)
	if b == nil {
		return
	}
	caller, _, ok := s.verifyFed(w, r, b)
	if !ok {
		return
	}
	var target string
	g, ok := s.eventAccess(caller)
	nonce := r.Header.Get("X-ARA-Nonce")
	if !ok || !g.Share || json.Unmarshal(b, &target) != nil || target != s.panelIdent.PanelID || len(nonce) != 64 {
		w.WriteHeader(403)
		return
	}
	s.nodeLog.Lock()
	h, err := s.loadNodeHistory()
	s.nodeLog.Unlock()
	if err != nil {
		w.WriteHeader(503)
		return
	}
	v := eventSnapshot{Peer: target, Recipient: caller, At: time.Now().Unix(), Events: []nodeEvent{}}
	for i := len(h.Events) - 1; i >= 0 && len(v.Events) < 128; i-- {
		v.Events = append(v.Events, h.Events[i])
	}
	data, err := json.Marshal(v)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	if current, ok := s.eventAccess(caller); !ok || current != g {
		w.WriteHeader(403)
		return
	}
	writeJSON(w, 200, signedEvents{Data: data, Signature: s.panelIdent.Sign("RESPONSE", eventExchangePath, v.At, nonce, data)})
}
func (s *server) fetchSharedEvents(r *http.Request, peer string, client *http.Client) (eventSnapshot, error) {
	var empty eventSnapshot
	grant, ok := s.eventAccess(peer)
	if !ok || !grant.Receive || !eventOrigin(grant.Origin) {
		return empty, os.ErrPermission
	}
	pub, _, err := s.store.LinkedPanelPubKey(peer)
	if err != nil {
		return empty, os.ErrPermission
	}
	challenge := make([]byte, 32)
	if _, err = rand.Read(challenge); err != nil {
		return empty, err
	}
	nonce := hex.EncodeToString(challenge)
	ts := time.Now().Unix()
	body, _ := json.Marshal(peer)
	req, err := http.NewRequestWithContext(r.Context(), "POST", grant.Origin+eventExchangePath, bytes.NewReader(body))
	if err != nil {
		return empty, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-ARA-Panel", s.panelIdent.PanelID)
	req.Header.Set("X-ARA-Timestamp", fmt.Sprint(ts))
	req.Header.Set("X-ARA-Nonce", nonce)
	req.Header.Set("X-ARA-Signature", s.panelIdent.Sign("POST", eventExchangePath, ts, nonce, body))
	if client == nil {
		client = service.NewFedCall(grant.Origin, s.panelIdent).HTTP
	}
	resp, err := client.Do(req)
	if err != nil {
		return empty, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return empty, os.ErrPermission
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 262145))
	var packet signedEvents
	var v eventSnapshot
	if err != nil || len(b) > 262144 || json.Unmarshal(b, &packet) != nil || json.Unmarshal(packet.Data, &v) != nil ||
		v.Peer != peer || v.Recipient != s.panelIdent.PanelID || len(v.Events) > 128 ||
		fedauth.Verify(pub, "RESPONSE", eventExchangePath, v.At, nonce, packet.Signature, packet.Data, time.Now()) != nil {
		return empty, os.ErrInvalid
	}
	if now, ok := s.eventAccess(peer); !ok || now != grant {
		return empty, os.ErrPermission
	}
	return v, nil
}
func (s *server) handleRemoteEvents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "GET" {
		w.WriteHeader(405)
		return
	}
	v, err := s.fetchSharedEvents(r, r.URL.Query().Get("peer"), nil)
	if err != nil {
		writeJSON(w, 502, map[string]string{"error": "PEER_EVENTS_UNAVAILABLE"})
		return
	}
	writeJSON(w, 200, v)
}
