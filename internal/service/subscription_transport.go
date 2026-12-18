package service

import (
	"fmt"

	"aravpn/core/transportprofile"
	"aravpn/internal/transport"
)

// catalogTransport decodes only the VLESS wire formats that ARA actually
// renders. Reject unknown or contradictory transport hints, rather than
// silently installing a raw TCP connection in place of WebSocket.
func catalogTransport(profile, outbound map[string]any) (string, error) {
	choice := "tcp"
	if raw, ok := outbound["transport"]; ok {
		settings, ok := raw.(map[string]any)
		if !ok || settings["type"] != "ws" || settings["path"] != transport.WebSocketPath {
			return "", fmt.Errorf("UNSUPPORTED_CAPABILITY: неизвестный транспорт профиля / unsupported profile transport")
		}
		choice = "ws"
	}
	tls, _ := outbound["tls"].(map[string]any)
	if raw, exists := tls["reality"]; exists {
		reality, _ := raw.(map[string]any)
		if choice != "tcp" || outbound["type"] != "vless" || tls["enabled"] != true || reality["enabled"] != true || outbound["flow"] != nil || tls["certificate_path"] != nil {
			return "", fmt.Errorf("VALIDATION_FAILED: несовместимые настройки REALITY / incompatible REALITY options")
		}
		var params transportprofile.TLS
		params.ServerName, _ = tls["server_name"].(string)
		params.RealityPublicKey, _ = reality["public_key"].(string)
		params.RealityShortID, _ = reality["short_id"].(string)
		if err := params.ValidateRealityClient(); err != nil {
			return "", err
		}
		choice = "reality"
	}
	if declared, ok := profile["transport"]; ok && declared != choice {
		return "", fmt.Errorf("VALIDATION_FAILED: транспорт профиля не совпадает / inconsistent profile transport")
	}
	return choice, nil
}

// Select among transports of the first matching route. An unavailable
// explicit transport must never silently select another exit or identity.
func pickCatalogOutbound(profs []any, opts FollowOptions, existing *osProfile) (map[string]any, string, error) {
	var first map[string]any
	var firstTransport, server, uuid, sni, node, kind, routeKey string
	var port float64
	want := opts.Transport
	if want == "" && existing != nil {
		want = existing.Transport
	}
	for _, v := range profs {
		p, _ := v.(map[string]any)
		cfg, _ := p["client_config"].(map[string]any)
		obs, _ := cfg["outbounds"].([]any)
		if len(obs) == 0 {
			continue
		}
		ob, _ := obs[0].(map[string]any)
		id, _ := ob["uuid"].(string)
		if id == "" || opts.EnrolledUUID != "" && opts.EnrolledUUID != id {
			continue
		}
		tls, _ := ob["tls"].(map[string]any)
		if first == nil {
			server, _ = ob["server"].(string)
			port, _ = ob["server_port"].(float64)
			uuid = id
			sni, _ = tls["server_name"].(string)
			node, _ = p["node_id"].(string)
			kind, _ = p["kind"].(string)
			routeKey, _ = p["route_key"].(string)
		} else if ob["server"] != server || id != uuid || p["node_id"] != node || p["kind"] != kind {
			continue
		} else if routeKey != "" {
			// The same authorized route has a dedicated port and SNI on REALITY.
			if p["route_key"] != routeKey {
				continue
			}
		} else if ob["server_port"] != port || tls["server_name"] != sni {
			continue
		}
		t, err := catalogTransport(p, ob)
		if err != nil {
			return nil, "", err
		}
		if first == nil {
			first, firstTransport = ob, t
		}
		if want == "" || t == want {
			return ob, t, nil
		}
	}
	if first == nil {
		return nil, "", fmt.Errorf("AUTH_FAILED: catalog has no profile for this device's enrolled identity")
	}
	if opts.Transport != "" {
		return nil, "", fmt.Errorf("UNSUPPORTED_CAPABILITY: транспорт недоступен для этого маршрута / transport unavailable for this route")
	}
	return first, firstTransport, nil
}
