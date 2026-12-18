package edgeconfval

import (
	"aravpn/internal/portguard"
	"encoding/json"
)

// ValidatePorts is shared by plan, apply, sync and standalone startup. It
// never probes the operator's machine when preparing another host's config.
func ValidatePorts(b []byte) error {
	var cfg struct {
		Access string                    `json:"access_listen"`
		Socks  string                    `json:"socks_listen"`
		Routes []struct{ Listen string } `json:"routes"`
		Exits  []exitNode                `json:"exits"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return err
	}
	var ports portguard.Set
	if err := ports.AddTCP(cfg.Access, portguard.Access); err != nil {
		return err
	}
	if err := ports.AddTCP(cfg.Socks, portguard.Socks); err != nil {
		return err
	}
	for _, r := range cfg.Routes {
		if err := ports.AddTCP(r.Listen, portguard.Route); err != nil {
			return err
		}
	}
	for _, e := range cfg.Exits {
		addr := e.SOCKSAddr
		if e.Backbone != nil {
			addr = e.Backbone.SOCKSAddr
		}
		if err := ports.Adapter(addr); err != nil {
			return err
		}
	}
	return nil
}
