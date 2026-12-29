package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"aravpn/internal/backbone"
	"aravpn/internal/backbone/manager"
	"aravpn/internal/controlstore"
)

// The panel can prepare a public plan and select a pre-approved route.
// It never receives the private keys, SSH credentials or a root shell.
func (s *server) pairRuntime() string {
	if s.backboneRuntime != "" {
		return s.backboneRuntime
	}
	return manager.Runtime
}

func (s *server) pairLink(id string) bool {
	link, err := s.store.GetLink(id)
	if err != nil || link.RevokedAt != nil {
		return false
	}
	for _, node := range []string{link.EdgeID, link.ExitID} {
		n, err := s.store.GetNode(node)
		if err != nil || n.RevokedAt != nil {
			return false
		}
	}
	return true
}

func (s *server) handleBackbones(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	items := manager.ListEdges(s.pairRuntime(), time.Now())
	out := make([]backbone.Status, 0, len(items))
	for _, pair := range items {
		if pair.LinkID != "" && s.pairLink(pair.LinkID) {
			out = append(out, pair)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"pairs": out})
}

var serviceUserPattern = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_-]{0,62}$`)
var statusFilePattern = regexp.MustCompile(`^/(var/lib|opt|run)/[a-zA-Z0-9_./-]+$`)

func (s *server) handleBackbonePlan(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, backbone.MaxDocument))
	if err != nil {
		writeErr(w, fmt.Errorf("VALIDATION_FAILED: invalid pair / проверьте параметры пары"))
		return
	}
	p, err := backbone.Decode(b)
	if err != nil {
		writeErr(w, fmt.Errorf("VALIDATION_FAILED: %w", err))
		return
	}
	if !s.pairLink(p.LinkID) {
		writeErr(w, fmt.Errorf("CONFLICT: select an active link / выберите действующую связь"))
		return
	}
	for _, other := range manager.ListEdges(s.pairRuntime(), time.Now()) {
		if other.Name != p.Name && (p.Slot == other.Slot || p.Subnet.String() == other.Subnet || (p.Port <= other.Port+2 && other.Port <= p.Port+2)) {
			writeErr(w, fmt.Errorf("CONFLICT: pair slot, subnet or ports in use / номер, подсеть или диапазон портов уже заняты"))
			return
		}
		if (other.LinkID == p.LinkID) != (other.Name == p.Name) {
			writeErr(w, fmt.Errorf("CONFLICT: another pair uses this name or link / имя или связь уже заняты другой парой"))
			return
		}
	}
	plan, err := p.Plan()
	if err != nil {
		writeErr(w, fmt.Errorf("VALIDATION_FAILED: %w", err))
		return
	}
	// Optional hints for a local operator. Neither path nor username can
	// ever be set by this endpoint. Keep old panels without monitoring usable.
	path, panelUser := "", ""
	if statusFilePattern.MatchString(s.edgeStatusPath) && filepath.Clean(s.edgeStatusPath) == s.edgeStatusPath && len(s.edgeStatusPath) <= 512 {
		path = s.edgeStatusPath
	}
	if u, err := user.Current(); err == nil && os.Geteuid() != 0 && serviceUserPattern.MatchString(u.Username) {
		panelUser = u.Username
	}
	ready := false
	if view, err := readEdgeObservation(path, time.Now()); err == nil {
		for _, node := range view.Nodes {
			if t := node.Transit; t != nil && t.Link == p.LinkID && len(t.Adapters) > 0 && t.Reason != "stale" && t.Reason != "invalid_config" {
				ready = true
				for _, a := range t.Adapters {
					if a.ServicePort != 0 && (a.Network == "tcp" && !slices.Contains(p.TCP, a.ServicePort) || a.Network == "udp" && !slices.Contains(p.UDP, a.ServicePort)) {
						writeErr(w, fmt.Errorf("VALIDATION_FAILED: include all deployed ports for this link / добавьте все порты этой связи из отчёта Edge"))
						return
					}
				}
			}
		}
	}
	peers := make(map[string]string)
	if p.RescueSSH {
		for _, lane := range p.Lanes(backbone.Edge) {
			peers[lane.Kind] = lane.ProbePeer.String()
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"plan": plan, "status_path": path, "panel_user": panelUser, "observed": ready, "ssh_peers": peers})
}

func (s *server) handleBackboneMode(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		LinkID string `json:"link_id"`
		Name   string `json:"name"`
		manager.Preference
	}
	if !decodeLinkRequest(w, r, &req) {
		return
	}
	if !backbone.ValidName(req.Name) || req.LinkID == "" || !s.pairLink(req.LinkID) {
		writeErr(w, fmt.Errorf("CONFLICT: unknown pair / связь недоступна"))
		return
	}
	audit := controlstore.AuditEntry{Actor: "operator", Action: "link.backbone.mode", ObjectID: req.LinkID, Result: "denied"}
	defer func() { s.audit.Append(audit) }()
	root := s.pairRuntime()
	status, err := manager.ReadStatus(root, req.Name, backbone.Edge)
	if err != nil || !status.Fresh(time.Now()) || status.LinkID != req.LinkID || req.Hash != status.Hash {
		writeErr(w, fmt.Errorf("PLAN_STALE: refresh link status / обновите состояние связи"))
		return
	}
	allowed := slices.ContainsFunc(status.Paths, func(l backbone.LaneStatus) bool { return req.Preferred == l.Kind })
	modeOK := req.Mode == backbone.Direct || req.Mode == backbone.Emergency || req.Mode == backbone.Auto && status.AutoAvailable
	if !allowed || !modeOK || (req.Retry && (req.Mode != backbone.Auto || !status.Emergency)) {
		writeErr(w, fmt.Errorf("VALIDATION_FAILED: mode or path unavailable / режим или путь недоступен"))
		return
	}
	if err := manager.Change(r.Context(), root, req.Name, req.Preference); err != nil {
		writeErr(w, fmt.Errorf("CONFLICT: no acknowledgement from the local service, check --panel-user / нет подтверждения от службы, проверьте --panel-user"))
		return
	}
	next, err := manager.ReadStatus(root, req.Name, backbone.Edge)
	if err != nil || !next.Fresh(time.Now()) || next.Hash != req.Hash || next.LinkID != req.LinkID || next.Mode != req.Mode || next.Preferred != req.Preferred {
		writeErr(w, fmt.Errorf("PLAN_STALE: verify the current route / проверьте текущий маршрут"))
		return
	}
	audit.Result = "ok"
	writeJSON(w, http.StatusOK, next)
}
