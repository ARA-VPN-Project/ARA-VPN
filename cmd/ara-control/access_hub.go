package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"aravpn/internal/accesshub"
	"aravpn/internal/controlstore"
	"aravpn/internal/portguard"
	"aravpn/internal/service"
)

func (s *server) gatewayStatus() accesshub.Status {
	if os.Getenv("ARA_LOCAL_SUB_EDGE") == "" {
		return accesshub.Status{State: "offline"}
	}
	st := accesshub.ReadStatus(s.stateDir)
	// A recently stopped Edge can still report its previous Trojan flag.
	// Never advertise capabilities from the shutdown snapshot.
	if st.State == "" || st.State == "offline" {
		return accesshub.Status{State: "offline"}
	}
	// Public capabilities never disclose internal bind addresses or adapter ownership.
	st.BindIPs = nil
	st.AdapterOwners = nil
	st.Reserved = nil
	st.Pairs = nil
	return st
}
func (s *server) hysteriaReady(port int) bool { return s.gatewayStatus().Hysteria[port] }
func (s *server) anyTLSPort(port int) int     { return s.gatewayStatus().AnyTLS[port] }
func (s *server) trojanReady() bool           { return localTrojanEnabled() || s.gatewayStatus().Trojan }

var ingressPlanLock sync.Mutex

type ingressRequest struct {
	Settings accesshub.Settings `json:"settings"`
	Hash     string             `json:"plan_hash"`
	Expires  int64              `json:"expires"`
}

func (s *server) handleClientTransports(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ingressPlanLock.Lock()
	defer ingressPlanLock.Unlock()
	st := s.gatewayStatus()
	if r.Method == http.MethodGet {
		writeJSON(w, 200, st)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(405)
		return
	}
	var input ingressRequest
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	d.DisallowUnknownFields()
	if d.Decode(&input) != nil || d.Decode(new(any)) != io.EOF || !input.Settings.Valid() {
		http.Error(w, "INVALID_TRANSPORT_PLAN", 400)
		return
	}
	if st.State != "offline" {
		st = accesshub.ReadStatus(s.stateDir)
	}
	if st.State == "offline" || len(st.TLS) == 0 {
		http.Error(w, "EDGE_OFFLINE", 409)
		return
	}
	if input.Settings.Reality || input.Settings.AnyTLS || input.Settings.Hysteria2 {
		var prev map[int]int
		if st.Current.Base == input.Settings.Base {
			prev = st.Pairs
		}
		pairs, err := accesshub.AssignPorts(input.Settings.Base, st.TLS, prev)
		if err != nil {
			writeErr(w, err)
			return
		}
		extra := append(portguard.Set(nil), st.Reserved...)
		if b, e := portguard.Parse(s.managementListen, portguard.Admin); e == nil {
			extra = append(extra, b)
		}
		if s.store != nil {
			_, routes, err := controlstore.LocalIngressRoutes(filepath.Join(s.stateDir, "control.db"), os.Getenv("ARA_LOCAL_SUB_EDGE"))
			if err != nil {
				writeErr(w, err)
				return
			}
			for _, port := range routes {
				extra = append(extra, portguard.Binding{Port: port, Use: portguard.Route})
			}
		}
		if p := localSubscriptionRUPort(); p != 0 {
			extra = append(extra, portguard.Binding{Port: p, Use: portguard.Direct})
		}
		desired, err := accesshub.CheckPorts(input.Settings, st, pairs, extra)
		if err == nil {
			err = portguard.CheckSystem(desired, st.ActivePorts())
		}
		if err != nil {
			writeErr(w, err)
			return
		}
	}
	path := filepath.Join(s.stateDir, accesshub.DesiredFile)
	before, err := ingressDesiredState(path)
	if err != nil {
		http.Error(w, "STATE_UNAVAILABLE", 500)
		return
	}
	now := time.Now().Unix()
	if input.Hash == "" {
		input.Expires = now + 120
	}
	data, _ := json.Marshal(input.Settings)
	// Bind the confirmation to this Edge and its actual and desired settings.
	// A periodic refresh of the status timestamp alone must not expire it.
	plan, _ := json.Marshal([]any{"access-v2", os.Getenv("ARA_LOCAL_SUB_EDGE"), input.Expires, st.TLS, st.Current, st.BindIPs, st.Pairs, st.Reserved, before, input.Settings})
	sum := fmt.Sprintf("%x", sha256.Sum256(plan))
	if input.Hash == "" {
		input.Hash = sum
		writeJSON(w, 200, input)
		return
	}
	if input.Expires <= now || input.Expires > now+120 || input.Hash != sum {
		http.Error(w, "STALE_PLAN", 409)
		return
	}
	// A repeated request for the same settings must preserve the last
	// distinct rollback copy, including when a previous apply is pending.
	if len(before) > 0 && !bytes.Equal(before, data) {
		if err := service.DurableFileWrite(path+".previous", before); err != nil {
			http.Error(w, "BACKUP_FAILED", 500)
			return
		}
	}
	if err := service.DurableFileWrite(path, data); err != nil {
		http.Error(w, "APPLY_FAILED", 500)
		return
	}
	if s.audit != nil {
		s.audit.Append(controlstore.AuditEntry{Actor: "operator", Action: "access.transport.request", ObjectID: sum, Result: "pending"})
	}
	writeJSON(w, 202, map[string]string{"state": "pending"})
}

// Limit the rollback input to a small regular settings file in the
// service state directory. Never follow a link when taking a backup.
func ingressDesiredState(path string) ([]byte, error) {
	const limit = 16 << 10
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, os.ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		return nil, os.ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return nil, os.ErrInvalid
	}
	return data, nil
}
