package main

import (
	"net"
	"slices"
	"strconv"

	"aravpn/internal/accesshub"
	"github.com/google/uuid"
)

// For 0.1.2 and legacy delivery preferences the row is deliberately absent.
// Only explicit "only:" selections narrow Edge authorization.
func (s *subContext) permits(port int, method string) bool {
	allowed, restricted := s.LocalMethods[port]
	return !restricted || slices.Contains(allowed, method)
}

// Gateway inbounds authenticate the device's normal public credential.
// Each return hop instead gets a random, process-private bearer credential,
// scoped to a single device, listener and method. Never derive that value
// from a public UUID or include it in a snapshot, descriptor or log.
type returnGrant struct {
	sub, device, public, route, method string
	port                               int // policy = 0, pinned = actual listener port
}

type returnAccess struct {
	byGrant map[returnGrant]uuid.UUID
	byKey   map[uuid.UUID]returnGrant
}

// Published maps are immutable. Reuse an alias only while the identical grant
// remains present, so an unrelated change does not restart the gateway.
func returnPermissions(c *edgeConfig, previous *returnAccess) *returnAccess {
	if c.LocalPanel == nil {
		return nil
	}
	index := &returnAccess{byGrant: make(map[returnGrant]uuid.UUID), byKey: make(map[uuid.UUID]returnGrant)}
	for i := range c.Subscriptions {
		sub := &c.Subscriptions[i]
		for port, route := range sub.ProfileBudgets {
			for _, d := range sub.Devices {
				for _, method := range []string{"hysteria2", "anytls", "reality"} {
					if !sub.permits(port, method) {
						continue
					}
					grant := returnGrant{sub.SubscriptionID, d.DeviceID, d.UUID, route, method, port}
					var key uuid.UUID
					if previous != nil {
						key = previous.byGrant[grant]
					}
					if key == uuid.Nil {
						key = uuid.New()
					}
					index.byGrant[grant] = key
					index.byKey[key] = grant
				}
			}
		}
	}
	return index
}

func (c *edgeConfig) gatewayUsers(sub *subContext, d deviceAuth, port int, opt accesshub.Settings) []accesshub.ReturnUser {
	if c.returns == nil {
		return nil
	}
	var users []accesshub.ReturnUser
	add := func(method string, enabled bool) {
		grant := returnGrant{sub.SubscriptionID, d.DeviceID, d.UUID, sub.ProfileBudgets[port], method, port}
		if key, ok := c.returns.byGrant[grant]; enabled && ok {
			users = append(users, accesshub.ReturnUser{UUID: d.UUID, Method: method, ReturnUUID: key.String()})
		}
	}
	add("hysteria2", opt.Hysteria2)
	add("anytls", opt.AnyTLS)
	add("reality", opt.Reality)
	return users
}

func listenerKey(conn net.Conn, pin string) int {
	if pin == "" {
		return 0
	}
	if conn.LocalAddr() == nil {
		return -1
	}
	_, p, _ := net.SplitHostPort(conn.LocalAddr().String())
	port, _ := strconv.Atoi(p)
	if port < 1 || port > 65535 {
		return -1
	}
	return port
}

// Only the raw VLESS decoder can receive a gateway return hop. The registered
// identity is always the actual device, including for UDP and quota checks.
func (dp *edgeDatapath) bindVLESS(conn net.Conn, key [16]byte, pin, method string) (deviceAuth, bool) {
	a := liveAccess{pin: pin, port: listenerKey(conn, pin), method: method}
	dp.mu.Lock()
	defer dp.mu.Unlock()
	var ok bool
	if idx := dp.cfg.returns; idx != nil {
		if grant, found := idx.byKey[key]; found {
			if method != "tcp" || grant.port != a.port {
				return deviceAuth{}, false
			}
			a.dev, ok = dp.byDeviceID[grant.device]
			if !ok || a.dev.SubID != grant.sub || a.dev.UUID != grant.public {
				return deviceAuth{}, false
			}
			a.method, a.returnID = grant.method, key
			return a.dev, dp.registerAccess(conn, a)
		}
	}
	a.dev, ok = dp.lookupUUIDLocked(key)
	return a.dev, ok && dp.registerAccess(conn, a)
}

// A route grant is necessary but does not keep a disabled gateway alive.
// A return alias must also correspond to a currently running ingress.
type gatewayMethods struct{ reality, hy2, anytls, trojan bool }

func (m gatewayMethods) permits(method string) bool {
	switch method {
	case "reality":
		return m.reality
	case "hysteria2":
		return m.hy2
	case "anytls":
		return m.anytls
	}
	return false
}

func (dp *edgeDatapath) setGatewayMethods(s accesshub.Settings, running, trojan bool) {
	current := gatewayMethods{running && s.Reality, running && s.Hysteria2, running && s.AnyTLS, trojan}
	dp.mu.Lock()
	previous := dp.hubMethods
	dp.hubMethods = current
	dp.mu.Unlock()
	if previous != current {
		dp.pruneAccess()
	}
}
