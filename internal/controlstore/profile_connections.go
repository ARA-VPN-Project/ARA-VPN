package controlstore

import (
	"errors"
	"slices"
	"strings"
)

// The prefix separates an exact set of allowed connections from a legacy
// default format (e.g. "vless"), whose old share links may request other modes.
var connectionOrder = [...]string{"tcp", "ws", "reality", "trojan", "hysteria2", "anytls"}

var errConnections = errors.New("VALIDATION_FAILED: выберите хотя бы одно подключение без повторов / choose one or more distinct connections: tcp, ws, reality, trojan, hysteria2, anytls")

// SelectedConnections returns a canonical, nonempty set for explicit rows.
// An invalid or future format must never implicitly grant all protocols.
func SelectedConnections(protocols string) ([]string, bool, error) {
	raw, explicit := strings.CutPrefix(protocols, "only:")
	if !explicit {
		switch protocols {
		case "", "vless", "mixed", "vless-trojan", "vless-hysteria2", "vless-anytls":
			return nil, false, nil
		default:
			return nil, false, errConnections
		}
	}
	if raw == "" || len(raw) > 64 {
		return nil, true, errConnections
	}
	parts := strings.Split(raw, ",")
	var selected []string
	for _, mode := range connectionOrder {
		if slices.Contains(parts, mode) {
			selected = append(selected, mode)
		}
	}
	if len(selected) != len(parts) {
		return nil, true, errConnections
	}
	return selected, true, nil
}

// ProfileProtocols canonicalizes the explicit API/CLI selection on storage.
// Older requests (including old databases) keep their original export format.
func ProfileProtocols(value string) (string, error) {
	selected, explicit, err := SelectedConnections(value)
	if err != nil {
		return "", err
	}
	if explicit {
		return "only:" + strings.Join(selected, ","), nil
	}
	if value == "" {
		return "vless", nil
	}
	return value, nil
}
