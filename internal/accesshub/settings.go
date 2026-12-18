package accesshub

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"aravpn/core/transportprofile"
	"aravpn/internal/portguard"
)

// Settings contain no key material. The operators select protocols. Edge
// derives the actual bind address and ingress ports from its trusted config.
type Settings struct {
	Reality     bool   `json:"reality"`
	RealitySite string `json:"reality_site,omitempty"`
	Hysteria2   bool   `json:"hysteria2"`
	AnyTLS      bool   `json:"anytls"`
	Trojan      bool   `json:"trojan"`
	Base        int    `json:"base"`
}

func (s Settings) Valid() bool {
	_, err := transportprofile.RealitySite(s.RealitySite)
	return err == nil && (s.Reality || s.RealitySite == "") && s.Base >= 1024 && s.Base <= 65400
}

type Status struct {
	AdapterOwners map[string]string `json:"adapter_owners,omitempty"`
	BindIPs       map[int]string    `json:"bind_ips,omitempty"`
	Reserved      portguard.Set     `json:"reserved_ports,omitempty"`
	Pairs         map[int]int       `json:"port_pairs,omitempty"`
	At            time.Time         `json:"at"`
	State         string            `json:"state"`
	Current       Settings          `json:"current"`
	OwnSNI        string            `json:"own_sni,omitempty"`
	TLS           []int             `json:"tls"`
	Trojan        bool              `json:"trojan"`
	Reality       map[int]int       `json:"reality_ports,omitempty"`
	Hysteria      map[int]bool      `json:"hysteria_ports,omitempty"`
	AnyTLS        map[int]int       `json:"anytls_ports,omitempty"`
}

const DesiredFile = "client-transports.json"
const StatusFile = "client-transports-status.json"

func ReadStatus(dir string) Status {
	var st Status
	if dir != "" {
		b, err := os.ReadFile(filepath.Join(dir, StatusFile))
		if err == nil && len(b) < 65536 && json.Unmarshal(b, &st) == nil && time.Since(st.At) < 15*time.Second && time.Since(st.At) > -time.Second {
			return st
		}
	}
	return Status{State: "offline"}
}
