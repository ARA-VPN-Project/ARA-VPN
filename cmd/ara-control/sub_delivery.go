package main

import (
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"aravpn/internal/controlstore"
	"aravpn/internal/service"
)

type subscriptionDelivery struct {
	svc      *service.Service
	sub      *controlstore.Subscription
	profiles []controlstore.SubscriptionProfile
	uuid     string
}

// Public fetch and authenticated sharing both resolve the actual bearer.
// A missing or expired device link must not fall back to the primary UUID.
// A failed preview concerns the link, never the operator's panel session.
func (s *server) subscriptionDelivery(w http.ResponseWriter, token string, preview bool) *subscriptionDelivery {
	st, err := s.store2()
	if err != nil {
		http.Error(w, `{"error":"INTERNAL"}`, http.StatusInternalServerError)
		return nil
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	authStatus := http.StatusUnauthorized
	if preview {
		authStatus = http.StatusConflict
	}
	sub, _, ferr := st.FindSubscriptionByTokenWithGrace(token)
	deviceID := ""
	if ferr != nil {
		sub, deviceID, ferr = st.FindSubscriptionDeviceLink(token)
	}
	if ferr != nil || sub == nil || sub.RevokedAt != nil || (sub.ExpiresAt != nil && !time.Now().Before(*sub.ExpiresAt)) {
		http.Error(w, `{"error":"AUTH_FAILED: subscription token is invalid, expired or revoked"}`, authStatus)
		return nil
	}
	if sub.TransferredTo != "" && sub.OwnerPanel != s.panelIdentity().PanelID {
		if preview {
			http.Error(w, `{"error":"NOT_OWNER"}`, http.StatusConflict)
			return nil
		}
		// ownership moved: a notice, not a second authority. fetch_base is
		// the base recorded by THIS panel at transfer time — the client
		// validates the destination independently before following.
		fb, _ := st.SubscriptionFetchBase(sub.ID)
		writeJSON(w, http.StatusOK, map[string]any{"schema": "ara.subscription/v1",
			"moved": true, "owner_panel": sub.OwnerPanel, "transferred_to": sub.TransferredTo,
			"fetch_base": fb})
		return nil
	}
	if sub.Active != nil && !*sub.Active {
		// imported-pending: an authority exists elsewhere; never serve a
		// half-transferred catalog
		writeJSON(w, http.StatusConflict, map[string]any{"schema": "ara.subscription/v1",
			"transfer_pending": true, "owner_panel": sub.OwnerPanel})
		return nil
	}
	profs, err := st.ListSubscriptionProfiles(sub.ID)
	if err != nil {
		http.Error(w, `{"error":"INTERNAL"}`, http.StatusInternalServerError)
		return nil
	}
	// the client profile UUID comes from the subscription's account device
	uuid, err := st.SubscriptionDeviceUUID(sub.ID, deviceID, time.Now())
	if err != nil {
		http.Error(w, `{"error":"AUTH_FAILED"}`, authStatus)
		return nil
	}
	svc, err := s.service()
	if err != nil {
		http.Error(w, "UNAVAILABLE", http.StatusServiceUnavailable)
		return nil
	}
	return &subscriptionDelivery{svc: svc, sub: sub, profiles: profs, uuid: uuid}
}

func (d *subscriptionDelivery) nativeCatalog() (map[string]any, error) {
	caPath := os.Getenv("ARA_SUB_CA")
	switch caPath {
	case "":
		caPath = "/etc/ara/ca.crt"
	case "system":
		// Public-CA deployments use each client's own trust store.
		caPath = ""
	}
	// B24: SNI is PER PROFILE (each ingress node's own hostname); the
	// global panel SNI is only the fallback when a profile has none.
	profs := slices.Clone(d.profiles)
	for i := range profs {
		if profs[i].SNI == "" {
			profs[i].SNI = os.Getenv("ARA_SUB_SNI")
			if profs[i].SNI == "" {
				profs[i].SNI = "edge.ara.lab"
			}
		}
	}
	return d.svc.SubscriptionCatalogViewPerSNI(d.sub, profs, d.uuid, caPath)
}

// Count the actual exports. Never send a derived credential, URL or native
// config to the panel as part of this check. Combined protocol names imply
// both schemes must be present. "mixed" always means all available schemes.
func (s *server) subscriptionFormats(d *subscriptionDelivery) map[string]int {
	counts := make(map[string]int)
	if d.uuid == "" || len(d.profiles) == 0 {
		return counts
	}
	if view, err := d.nativeCatalog(); err == nil {
		if ps, ok := view["profiles"].([]map[string]any); ok && len(ps) > 0 {
			counts["ara"] = len(ps)
		}
	}
	if configured, err := s.subscriptionLinks(d.svc, d.profiles, "", d.uuid); err == nil && len(configured) > 0 {
		counts["mobile"] = len(configured)
	}
	links, err := s.subscriptionLinks(d.svc, d.profiles, "mixed", d.uuid)
	if err != nil || len(links) == 0 {
		return counts
	}
	counts["mixed"] = len(links)
	for _, link := range links {
		scheme, _, _ := strings.Cut(link, ":")
		counts[scheme]++
	}
	for _, pair := range []string{"vless-trojan", "vless-hysteria2", "vless-anytls", "trojan-hysteria2"} {
		a, b, _ := strings.Cut(pair, "-")
		if counts[a] > 0 && counts[b] > 0 {
			counts[pair] = counts[a] + counts[b]
		}
	}
	return counts
}
