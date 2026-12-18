package service

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"aravpn/core/transportprofile"
	"aravpn/internal/accesshub"
	"aravpn/internal/controlstore"
)

// RealityPublic is the only input accepted from a provisioned REALITY bridge.
// It must never carry a private key or the address of a loopback listener.
type RealityPublic struct {
	ServerName string      `json:"server_name"`
	PublicKey  string      `json:"public_key"`
	ShortID    string      `json:"short_id"`
	Ports      map[int]int `json:"ports"`
}

type localReality struct {
	RealityPublic
	*LocalIngress
}

// LocalIngress ties secondary listeners to a local route registry.
type LocalIngress struct {
	edgeID string
	addr   string
	routes map[string]int
}

var errNoReality = errors.New("UNSUPPORTED_CAPABILITY: для маршрута не настроен REALITY / REALITY is unavailable on this route")

// A missing, malformed or overly permissive descriptor disables publication.
// Restrict the mapping to the panel's own active ingress, even after a transfer.
func (s *Service) localReality() *localReality {
	edge := os.Getenv("ARA_LOCAL_SUB_EDGE")
	if s == nil || edge == "" || s.State.Root == "" {
		return nil
	}
	path := filepath.Join(s.State.Root, "reality-public.json")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 65536 {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	if current, err := f.Stat(); err != nil || !os.SameFile(info, current) || current.Mode().Perm() != 0600 || current.Size() > 65536 {
		return nil
	}
	var d RealityPublic
	dec := json.NewDecoder(io.LimitReader(f, 65537))
	dec.DisallowUnknownFields()
	if dec.Decode(&d) != nil || dec.Decode(new(any)) != io.EOF || len(d.Ports) == 0 {
		return nil
	}
	tls := transportprofile.TLS{ServerName: d.ServerName, RealityPublicKey: d.PublicKey, RealityShortID: d.ShortID}
	if tls.ValidateRealityClient() != nil {
		return nil
	}
	seen := map[int]bool{}
	for from, to := range d.Ports {
		if from < 1 || from > 65535 || to < 1 || to > 65535 || d.Ports[to] != 0 || seen[to] {
			return nil
		}
		seen[to] = true
	}
	if _, err := os.Lstat(filepath.Join(s.State.Root, accesshub.StatusFile)); !os.IsNotExist(err) {
		st := accesshub.ReadStatus(s.State.Root)
		for from, to := range d.Ports {
			if st.Reality[from] != to {
				delete(d.Ports, from)
			}
		}
		if len(d.Ports) == 0 {
			return nil
		}
	}
	local := s.LocalIngress()
	if local == nil {
		return nil
	}
	return &localReality{RealityPublic: d, LocalIngress: local}
}

func (s *Service) LocalIngress() *LocalIngress {
	edge := os.Getenv("ARA_LOCAL_SUB_EDGE")
	if s == nil || s.State.Root == "" || edge == "" {
		return nil
	}
	addr, routes, err := controlstore.LocalIngressRoutes(s.State.ControlDB(), edge)
	if err != nil || addr == "" {
		return nil
	}
	return &LocalIngress{edgeID: edge, addr: addr, routes: routes}
}

func (s *Service) RealityPorts() map[int]int {
	if d := s.localReality(); d != nil {
		return d.Ports
	}
	return nil
}

func (d *localReality) port(p controlstore.SubscriptionProfile) int {
	if d == nil {
		return 0
	}
	return d.Ports[d.portOf(p)]
}
func (d *LocalIngress) Owns(p controlstore.SubscriptionProfile) bool { return d.portOf(p) > 0 }
func (d *LocalIngress) portOf(p controlstore.SubscriptionProfile) int {
	if d == nil || p.IngressAddr != d.addr || p.Protocol != "vless" {
		return 0
	}
	port := p.RoutePort
	switch {
	case p.Kind == "transit" && port == 0 && p.NodeID == d.edgeID:
		_, text, err := net.SplitHostPort(p.IngressAddr)
		if err != nil {
			return 0
		}
		port, _ = strconv.Atoi(text)
	case p.Kind == "direct" && port > 0 && p.NodeID == d.edgeID:
		if strconv.Itoa(port) != os.Getenv("ARA_LOCAL_SUB_RU_PORT") {
			return 0
		}
	case p.Kind == "transit" && port > 0 && p.NodeID != d.edgeID && d.routes[p.NodeID] == port:
	default:
		return 0
	}
	return port
}

// A legacy preset determines which VLESS variants to export. For an exact
// selection only explicitly checked variants may appear, even in native JSON.
func profileVariants(p controlstore.SubscriptionProfile) ([]string, error) {
	selected, explicit, err := controlstore.SelectedConnections(p.Protocols)
	if err != nil {
		return nil, err
	}
	if explicit {
		var variants []string
		for _, choice := range selected {
			switch choice {
			case "tcp", "ws", "reality":
				variants = append(variants, choice)
			}
		}
		return variants, nil
	}
	choice, err := controlstore.ProfileTransport(p.Transport)
	if err != nil {
		return nil, err
	}
	switch choice {
	case "both":
		return []string{"tcp", "ws"}, nil
	case "tcp-reality":
		return []string{"tcp", "reality"}, nil
	case "all":
		return []string{"tcp", "ws", "reality"}, nil
	default:
		return []string{choice}, nil
	}
}

// Check new explicit choices against this route, not a different listener
// on the same host. Legacy preferences retain their original semantics.
func (s *Service) checkProfileConnections(profs []controlstore.SubscriptionProfile) error {
	var d *localReality
	var local *LocalIngress
	var st accesshub.Status
	for _, p := range profs {
		variants, err := profileVariants(p)
		if err != nil {
			return err
		}
		if slices.Contains(variants, "reality") {
			if d == nil {
				d = s.localReality()
			}
			if d.port(p) == 0 {
				return errNoReality
			}
		}
		selected, explicit, err := controlstore.SelectedConnections(p.Protocols)
		if err != nil {
			return err
		}
		if !explicit || len(selected) == len(variants) {
			continue
		}
		if local == nil {
			local = s.LocalIngress()
			st = accesshub.ReadStatus(s.State.Root)
		}
		port := local.portOf(p)
		if port == 0 || os.Getenv("ARA_SUB_CA") != "system" {
			return errors.New("UNSUPPORTED_CAPABILITY: для дополнительных протоколов нужен локальный вход с публичным TLS / additional protocols require a local ingress with public TLS")
		}
		for _, mode := range selected {
			ready := true
			switch mode {
			case "hysteria2":
				ready = st.State != "offline" && st.State != "" && st.Hysteria[port]
			case "anytls":
				v := st.AnyTLS[port]
				ready = st.State != "offline" && st.State != "" && v > 0 && v <= 65535 && v != port
			case "trojan":
				ready = os.Getenv("ARA_LOCAL_TROJAN") == "1" || st.State != "offline" && st.State != "" && st.Trojan && slices.Contains(st.TLS, port)
			}
			if !ready {
				return errors.New("UNSUPPORTED_CAPABILITY: вход недоступен на этом маршруте / listener unavailable on this route: " + mode)
			}
		}
	}
	return nil
}

// PublishedProfile carries public client settings only. The digest identifies
// which variants belong to one stored grant even when the network port varies.
type PublishedProfile struct {
	controlstore.SubscriptionProfile
	RouteKey  string
	PublicKey string
	ShortID   string
}

// PublishedProfiles expands a stored route only at delivery time. All variants
// share the device UUID, per-route budget and exit grant. No binding means no
// REALITY publication. In particular a REALITY-only route never becomes TCP.
func (s *Service) PublishedProfiles(profs []controlstore.SubscriptionProfile) ([]PublishedProfile, error) {
	var d *localReality
	checked := false
	// Keep the first variant of each route in its original slot. An old
	// client can select by label or by index, so append alternatives last.
	out := make([]PublishedProfile, 0, len(profs))
	var extra []PublishedProfile
	for _, p := range profs {
		variants, err := profileVariants(p)
		if err != nil {
			return nil, err
		}
		for index, variant := range variants {
			q := PublishedProfile{SubscriptionProfile: p, RouteKey: controlstore.ProfileKey(p)}
			q.Transport = variant
			if variant == "reality" {
				if !checked {
					d = s.localReality()
					checked = true
				}
				port := d.port(p)
				if port == 0 {
					continue
				}
				q.RoutePort = port
				q.SNI = d.ServerName
				q.PublicKey = d.PublicKey
				q.ShortID = d.ShortID
			}
			if index > 0 {
				suffix := " · " + strings.ToUpper(variant)
				q.LabelRU += suffix
				q.LabelEn += suffix
				extra = append(extra, q)
				continue
			}
			out = append(out, q)
		}
	}
	out = append(out, extra...)
	for i := range out {
		out[i].Seq = i + 1
	}
	return out, nil
}
