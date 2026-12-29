package service

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	"aravpn/core/transportprofile"
	"aravpn/internal/controlstore"
	"aravpn/internal/portguard"
)

// Only the trusted descriptor is installed under ARA_TRANSIT_DIR, never
// the private sing-box adapter or server configs.
type transitAdapter struct {
	ProfileID   string `json:"profile_id"`
	SocksAddr   string `json:"socks_addr"`
	ServicePort int    `json:"service_port,omitempty"`
	Network     string `json:"network,omitempty"`
}
type transitDescriptor struct {
	ExitID   string           `json:"exit_id"`
	LinkID   string           `json:"link_id"`
	Adapters []transitAdapter `json:"adapters"`
}

var transitFilePart = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

// TransitStageAlternatives assigns parallel ports in sorted ID order so a
// manual switch or changing the preference list alone never swaps credentials
// between listening sockets. Changing membership requires redeployment.
func (s *Service) TransitStageAlternatives(linkID string, requested []string, ep transportprofile.Endpoint, socksHost string, socksPort int, serverCert, serverKey, out string) ([]string, error) {
	return s.StageTransitForEdge(linkID, requested, ep, socksHost, socksPort, serverCert, serverKey, out, false)
}

// StageTransitForEdge records only the port and transport needed for a
// standby plan. Old Edge builds reject unknown descriptor fields. A caller
// staging for a previous release can opt into the original schema.
func (s *Service) StageTransitForEdge(linkID string, requested []string, ep transportprofile.Endpoint, socksHost string, socksPort int, serverCert, serverKey, out string, legacy bool) ([]string, error) {
	st, err := s.OpenControlStore()
	if err != nil {
		return nil, err
	}
	defer st.Close()
	l, err := st.GetLink(linkID)
	if err != nil {
		return nil, err
	}
	before := l
	if requested != nil {
		l, err = st.PlanLinkSelection(l, nil, controlstore.TransportOrder{ProfileIDs: requested})
		if err != nil {
			return nil, err
		}
	}
	if l.RevokedAt != nil || l.ProfileID == nil || !transitFilePart.MatchString(l.ExitID) || !transitFilePart.MatchString(l.ID) || out == "" {
		return nil, fmt.Errorf("VALIDATION_FAILED: specify an active link with explicit profiles and a staging directory / нужны связь с профилями и каталог подготовки")
	}
	ids := slices.Clone(l.ProfileIDs)
	if len(ids) == 0 {
		ids = []string{*l.ProfileID}
	}
	slices.Sort(ids)
	if socksHost != "127.0.0.1" || socksPort < 1024 || socksPort > 65536-len(ids) || ep.Port < 1 || ep.Port > 65536-len(ids) {
		return nil, fmt.Errorf("VALIDATION_FAILED: expected 127.0.0.1 SOCKS ports 1024–65535 and available exit port range / проверьте диапазоны портов")
	}
	manifest := transitDescriptor{ExitID: l.ExitID, LinkID: l.ID}
	type staged struct {
		name string
		data []byte
	}
	var stagedFiles []staged
	add := func(name string, v any) error {
		data, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		stagedFiles = append(stagedFiles, staged{name, append(data, '\n')})
		return nil
	}
	for i, id := range ids {
		if !transitFilePart.MatchString(id) || i > 0 && id == ids[i-1] {
			return nil, fmt.Errorf("VALIDATION_FAILED: invalid profile id / недопустимое имя профиля")
		}
		p, err := st.GetTransportProfile(id)
		if err != nil {
			return nil, err
		}
		cert, key := serverCert, serverKey
		if p.Security == transportprofile.SecurityTLS && (!filepath.IsAbs(cert) || !filepath.IsAbs(key)) {
			return nil, fmt.Errorf("VALIDATION_FAILED: absolute TLS cert and key paths required / нужны абсолютные пути TLS")
		}
		if p.Security == transportprofile.SecurityREALITY {
			cert, key = "", ""
			if p.TLS == nil {
				return nil, fmt.Errorf("VALIDATION_FAILED: настройки REALITY отсутствуют / missing REALITY settings")
			}
			if p.TLS.RealitySite == "" || p.TLS.RealitySite == "local" {
				if pos := p.TLS.RealityHandshakePort - ep.Port; pos >= 0 && pos < len(ids) {
					other, err := st.GetTransportProfile(ids[pos])
					if err != nil {
						return nil, err
					}
					if other.Transport == transportprofile.TransportTCP {
						return nil, portguard.Conflict(p.TLS.RealityHandshakePort, false, portguard.Exit, portguard.Reality)
					}
				}
			}
		}
		endpoint := ep
		endpoint.Port += i
		adapter, inbound, err := renderTransitSelection(st, *l, id, endpoint, socksHost, socksPort+i, cert, key)
		if err != nil {
			return nil, err
		}
		if err = add(filepath.Join("edge", "exitch-"+l.ID+"-"+id+".json"), adapter); err != nil {
			return nil, err
		}
		if err = add(filepath.Join("exit", "exitin-"+l.ID+"-"+id+".json"), inbound); err != nil {
			return nil, err
		}
		item := transitAdapter{ProfileID: id, SocksAddr: fmt.Sprintf("127.0.0.1:%d", socksPort+i)}
		if !legacy && !ep.IPv6Only {
			item.ServicePort = endpoint.Port
			item.Network = string(p.Transport)
		}
		manifest.Adapters = append(manifest.Adapters, item)
	}
	if err = add(filepath.Join("descriptors", l.ExitID+".json"), manifest); err != nil {
		return nil, err
	}
	latest, err := st.GetLink(l.ID)
	if err != nil || !before.SameSelection(latest) || latest.RevokedAt != nil {
		return nil, fmt.Errorf("PLAN_STALE: link changed / настройки связи уже изменены")
	}
	// Reserve fresh private subdirectories. Never overwrite service files.
	if err = os.MkdirAll(out, 0700); err != nil {
		return nil, err
	}
	for _, name := range []string{"edge", "exit", "descriptors"} {
		if err = os.Mkdir(filepath.Join(out, name), 0700); err != nil {
			return nil, fmt.Errorf("use a fresh staging directory / используйте новый каталог: %w", err)
		}
	}
	var paths []string
	for _, f := range stagedFiles {
		path := filepath.Join(out, f.name)
		if err = DurableFileWrite(path, f.data); err != nil {
			return nil, err
		}
		paths = append(paths, path)
	}
	return paths, nil
}
