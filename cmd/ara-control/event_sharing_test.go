package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aravpn/core/fedauth"
	"aravpn/internal/controlstore"
)

const eventLinksTestPath = "/api/v1/panel/event-links"

type eventTestPanel struct {
	*server
	endpoint *httptest.Server
}

func eventPanels(t *testing.T) (*eventTestPanel, *eventTestPanel) {
	t.Helper()
	open := func(id string) *eventTestPanel {
		s := ingressTestServer(t)
		var err error
		s.panelIdent, err = fedauth.LoadOrCreate(s.stateDir, id)
		if err != nil {
			t.Fatal(err)
		}
		s.store, err = controlstore.Open(filepath.Join(s.stateDir, "control.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.store.Close() })
		h, err := s.loadNodeHistory()
		if err != nil {
			t.Fatal(err)
		}
		h.Paths["private-path"] = "private"
		h.Reports["private-receipt"] = reportReceipt{Restarts: 1}
		for i := 1; i <= 130; i++ {
			h.add(nodeEvent{At: time.Now().UTC(), Node: id + "-node", Source: "report", State: "active", Event: "warnings", Count: i})
		}
		if err = s.saveNodeHistory(h); err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewTLSServer(s.mux)
		t.Cleanup(ts.Close)
		return &eventTestPanel{s, ts}
	}
	a, b := open("panel-a"), open("panel-b")
	for local, peer := range map[*eventTestPanel]*eventTestPanel{a: b, b: a} {
		if err := local.store.AddLinkedPanel(peer.panelIdent.PanelID, peer.panelIdent.PublicHex(), "nodes,quota"); err != nil {
			t.Fatal(err)
		}
	}
	return a, b
}

func (p *eventTestPanel) allow(t *testing.T, peer *eventTestPanel, share, receive bool) {
	t.Helper()
	opt := eventPermission{Peer: peer.panelIdent.PanelID, Share: share, Receive: receive, Origin: peer.endpoint.URL + "/"}
	raw := ingressTestRequest(t, p.server, eventLinksTestPath, "POST", ingressTestJSON(t, opt), 200)
	if receive {
		opt.Origin = peer.endpoint.URL
	} else {
		opt.Origin = ""
	}
	var response struct {
		Links []eventPermission `json:"links"`
	}
	if json.Unmarshal(raw, &response) != nil || len(response.Links) != 1 || response.Links[0] != opt || bytes.Contains(raw, []byte(peer.panelIdent.PublicHex())) {
		t.Fatal("permission mismatch or exposed link key")
	}
}

func (p *eventTestPanel) pull(t *testing.T, peer *eventTestPanel, allowed bool) {
	t.Helper()
	v, err := p.fetchSharedEvents(httptest.NewRequest("GET", "https://control.example/", nil), peer.panelIdent.PanelID, peer.endpoint.Client())
	if !allowed {
		if err == nil || len(v.Events) > 0 {
			t.Fatal("unauthorized exchange")
		}
		return
	}
	if err != nil || v.Peer != peer.panelIdent.PanelID || v.Recipient != p.panelIdent.PanelID || len(v.Events) != 128 {
		t.Fatalf("missing signed snapshot: %v", err)
	}
	for i, e := range v.Events {
		if e.Node != v.Peer+"-node" || e.Count != 130-i {
			t.Fatal("history is reordered or includes another panel's records")
		}
	}
	h, err := p.loadNodeHistory()
	if err != nil || len(h.Events) != 130 || h.Events[0].Node != p.panelIdent.PanelID+"-node" {
		t.Fatal("peer history entered local journal")
	}
}

func TestEventSharingDirections(t *testing.T) {
	a, b := eventPanels(t)
	clear := httptest.NewRequest("POST", "http://control.example"+eventExchangePath, nil)
	clear.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	a.mux.ServeHTTP(w, clear)
	if w.Code != http.StatusForbidden {
		t.Fatal("proxy header bypassed TLS requirement")
	}
	ingressTestRequest(t, a.server, eventLinksTestPath, "GET", nil, 401)
	ingressTestRequest(t, a.server, eventLinksTestPath, "POST", nil, 401)
	ingressTestRequest(t, a.server, eventLinksTestPath, "DELETE", nil, 405)
	ingressTestRequest(t, a.server, "/api/v1/panel/events?peer=panel-b", "GET", nil, 401)
	a.pull(t, b, false)
	b.pull(t, a, false)
	b.allow(t, a, false, true)
	b.pull(t, a, false)
	a.allow(t, b, true, false)
	b.pull(t, a, true)
	a.pull(t, b, false)
	a.allow(t, b, true, true)
	a.pull(t, b, false)
	b.allow(t, a, true, true)
	a.pull(t, b, true)
	b.pull(t, a, true)
	b.allow(t, a, false, true)
	a.pull(t, b, false)
	b.pull(t, a, true)
	b.allow(t, a, false, false)
	b.pull(t, a, false)
	if fi, err := os.Stat(filepath.Join(a.stateDir, "event-links.json")); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("unprotected event permissions")
	}
}

func TestEventSharingOriginsAndRevocation(t *testing.T) {
	a, b := eventPanels(t)
	a.allow(t, b, true, true)
	b.allow(t, a, true, true)
	a.pull(t, b, true)
	for _, origin := range []string{
		"", "http://127.0.0.1:8080", "ftp://panel.example", "https://user@panel.example",
		"https://panel.example/path", "https://panel.example?query", "https://panel.example#frag",
		"https:///path", "https://panel.example:", "https://panel.example:0", "https://panel.example:65536",
	} {
		req := eventPermission{Peer: b.panelIdent.PanelID, Receive: true, Origin: origin}
		ingressTestRequest(t, a.server, eventLinksTestPath, "POST", ingressTestJSON(t, req), 400)
	}
	for _, raw := range []string{`{"peer":"panel-a","share":true}`, `{"peer":"unlinked","share":true}`, `{"peer":"panel-b","admin":true}`, `{"peer":"panel-b"}{}`} {
		ingressTestRequest(t, a.server, eventLinksTestPath, "POST", []byte(raw), 400)
	}
	a.pull(t, b, true)
	if err := a.store.RevokeLinkedPanel(b.panelIdent.PanelID); err != nil {
		t.Fatal(err)
	}
	a.pull(t, b, false)
	b.pull(t, a, false)
	if err := a.store.AddLinkedPanel(b.panelIdent.PanelID, b.panelIdent.PublicHex(), "nodes"); err != nil {
		t.Fatal(err)
	}
	if grant, ok := a.eventAccess(b.panelIdent.PanelID); !ok || grant.Share || grant.Receive || grant.Origin != "" {
		t.Fatal("re-link inherited a revoked grant")
	}
	a.allow(t, b, true, true)
	b.pull(t, a, true)
	replacement, err := fedauth.LoadOrCreate(t.TempDir(), b.panelIdent.PanelID)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.AddLinkedPanel(replacement.PanelID, replacement.PublicHex(), "nodes"); err != nil {
		t.Fatal(err)
	}
	if grant, ok := a.eventAccess(replacement.PanelID); !ok || grant.Share || grant.Receive || grant.Origin != "" {
		t.Fatal("key replacement preserved an old grant")
	}
	b.pull(t, a, false)
	a.pull(t, b, false)
}

type eventTestTransport func(*http.Request) (*http.Response, error)

func (f eventTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestEventSharingTamperAndReplay(t *testing.T) {
	reader, publisher := eventPanels(t)
	reader.allow(t, publisher, false, true)
	publisher.allow(t, reader, true, false)
	reader.pull(t, publisher, true)
	trusted := publisher.endpoint.Client().Transport
	for _, mode := range []string{"request-signature", "request-peer", "request-target", "signature", "recipient", "peer", "stale", "nonce", "oversized", "withdraw"} {
		t.Run(mode, func(t *testing.T) {
			client := &http.Client{Timeout: 5 * time.Second}
			client.Transport = eventTestTransport(func(req *http.Request) (*http.Response, error) {
				if req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != "" {
					t.Error("administrative credentials forwarded")
				}
				req = req.Clone(req.Context())
				nonce := req.Header.Get("X-ARA-Nonce")
				switch mode {
				case "request-signature":
					req.Header.Set("X-ARA-Signature", strings.Repeat("0", 128))
				case "request-peer":
					req.Header.Set("X-ARA-Panel", "unlinked")
				case "request-target":
					body, _ := json.Marshal("another-panel")
					ts := time.Now().Unix()
					req.Body = io.NopCloser(bytes.NewReader(body))
					req.ContentLength = int64(len(body))
					req.Header.Set("X-ARA-Timestamp", fmt.Sprint(ts))
					req.Header.Set("X-ARA-Signature", reader.panelIdent.Sign("POST", eventExchangePath, ts, nonce, body))
				}
				resp, err := trusted.RoundTrip(req)
				if err != nil {
					t.Errorf("TLS exchange failed: %v", err)
					return nil, err
				}
				if strings.HasPrefix(mode, "request-") {
					if resp.StatusCode != 401 && resp.StatusCode != 403 {
						t.Errorf("request accepted: %d", resp.StatusCode)
					}
					return resp, nil
				}
				if resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "no-store" {
					t.Error("missing valid response before tamper")
				}
				raw, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || bytes.Contains(raw, []byte("private-")) {
					t.Error("unexpected private snapshot metadata")
				}
				var packet signedEvents
				var data eventSnapshot
				if json.Unmarshal(raw, &packet) != nil || json.Unmarshal(packet.Data, &data) != nil {
					t.Error("invalid original packet")
				}
				switch mode {
				case "recipient":
					data.Recipient = "another-panel"
				case "peer":
					data.Peer = "another-panel"
				case "stale":
					data.At -= int64(fedauth.Skew/time.Second) + 30
				case "nonce":
					nonce = strings.Repeat("0", 64)
				case "oversized":
					data.Events = append(data.Events, nodeEvent{})
				case "withdraw":
					if _, err := reader.eventPermissions(&eventPermission{Peer: publisher.panelIdent.PanelID}); err != nil {
						t.Error(err)
					}
				}
				packet.Data, _ = json.Marshal(data)
				packet.Signature = publisher.panelIdent.Sign("RESPONSE", eventExchangePath, data.At, nonce, packet.Data)
				if mode == "signature" {
					packet.Signature = strings.Repeat("0", 128)
				}
				raw, _ = json.Marshal(packet)
				resp.Body = io.NopCloser(bytes.NewReader(raw))
				resp.ContentLength = int64(len(raw))
				return resp, nil
			})
			local := httptest.NewRequest("GET", "https://control.example/", nil)
			local.Header.Set("Authorization", "Bearer private-auth")
			local.Header.Set("Cookie", "private-cookie")
			got, err := reader.fetchSharedEvents(local, publisher.panelIdent.PanelID, client)
			if err == nil || len(got.Events) > 0 {
				t.Fatal("invalid snapshot accepted")
			}
		})
	}
}
