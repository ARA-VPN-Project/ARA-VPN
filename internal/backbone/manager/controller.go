package manager

import (
	"errors"
	"slices"
	"time"

	"aravpn/internal/backbone"
)

// All commands are bounded choices within a locally approved plan. A peer can
// only indicate the state of this pair. It cannot change ports or endpoints.
type Preference struct {
	Hash      string `json:"hash"`
	Mode      string `json:"mode"`
	Preferred string `json:"preferred"`
	Retry     bool   `json:"retry_direct,omitempty"`
}

func (p Preference) validate(plan backbone.Plan, automatic bool) error {
	if p.Hash != plan.Hash || !slices.Contains(plan.Config.Paths, p.Preferred) {
		return errors.New("stale plan or unstaged carrier / план устарел или путь не установлен")
	}
	if p.Mode != backbone.Direct && p.Mode != backbone.Emergency && !(p.Mode == backbone.Auto && automatic) || p.Retry && p.Mode != backbone.Auto {
		return errors.New("mode not available for this pair / режим недоступен для этой пары")
	}
	return nil
}

type decision struct {
	Preference
	Emergency bool `json:"emergency"`
}

func initial(plan backbone.Plan) decision {
	return decision{Preference: Preference{Hash: plan.Hash, Mode: plan.Config.Mode, Preferred: plan.Config.Paths[0]}, Emergency: plan.Config.Mode == backbone.Emergency}
}
func (d decision) signal() uint32 {
	var word uint32
	switch d.Mode {
	case backbone.Auto:
		word = 1
	case backbone.Direct:
		word = 2
	case backbone.Emergency:
		word = 3
	}
	if d.Emergency {
		word |= 1 << 8
	}
	if d.Preferred == backbone.GRE {
		word |= 1 << 16
	}
	return word
}

// Bits 2 and 3 echo the route actually installed on the peer. Keep them
// distinct from the operator preference and the automatic emergency latch.
const routeMask uint32 = 3 << 2

func withRoute(d decision, route string) uint32 {
	bits := map[string]uint32{backbone.IPIP: 1, backbone.GRE: 2, "unavailable": 3}
	return d.signal() | (bits[route] << 2)
}
func peerRoute(word uint32) string {
	return []string{backbone.Direct, backbone.IPIP, backbone.GRE, "unavailable"}[(word&routeMask)>>2]
}
func fromPeer(plan backbone.Plan, word uint32) (decision, bool) {
	word &^= routeMask
	if word == 0 || word&^uint32(0x10103) != 0 || word&3 == 0 {
		return decision{}, false
	}
	d := initial(plan)
	d.Mode = []string{"", backbone.Auto, backbone.Direct, backbone.Emergency}[word&3]
	d.Emergency = word&(1<<8) != 0
	d.Preferred = backbone.IPIP
	if word&(1<<16) != 0 {
		d.Preferred = backbone.GRE
	}
	return d, d.validate(plan, plan.Config.LinkID != "") == nil && (d.Mode == backbone.Auto || (d.Mode == backbone.Emergency) == d.Emergency)
}

type control struct {
	current          decision
	selector         backbone.Selector
	direct           backbone.DirectGate
	since, lastCheck time.Time
	directMS         *float64
	windows          map[directPort]time.Time
	kind             string
	lastPeer         time.Time
	switched         time.Time
}

func (c *control) set(d decision, now time.Time) {
	if d.Preferred != c.current.Preferred || d.Emergency && !c.current.Emergency {
		// The grace period protects a path already carrying traffic. When
		// first entering standby, or changing priorities explicitly, use
		// only a path that has just answered on this round.
		c.selector = backbone.Selector{}
	}
	c.current = d
	c.direct = backbone.DirectGate{Emergency: d.Emergency}
	c.since, c.lastCheck = time.Time{}, time.Time{}
	c.directMS = nil
	c.windows = nil
	c.kind = ""
	c.lastPeer = now
	c.switched = now
}
func (c *control) change(pref Preference, now time.Time) {
	emergency := pref.Mode == backbone.Emergency || pref.Mode == backbone.Auto && c.current.Emergency && !pref.Retry
	pref.Retry = false
	c.set(decision{pref, emergency}, now)
}

func (c *control) decide(plan backbone.Plan, side string, now time.Time, samples map[string]backbone.Sample, word uint32, observed string, at time.Time, check func() reachability) backbone.Status {
	state := ""
	if side == backbone.Exit {
		if remote, ok := fromPeer(plan, word); ok {
			c.lastPeer = now
			if remote != c.current {
				c.set(remote, now)
			}
		} else if c.current.Mode == backbone.Auto && c.current.Emergency && now.Sub(c.lastPeer) >= backbone.ReturnAfter {
			// Both carriers have disappeared. Edge can still test WAN via
			// the diagnostic source port, but its decision cannot reach Exit.
			// Expire only the auto override for replies to this same Edge.
			// Edge still blocks new flows until its independent trial.
			d := c.current
			d.Emergency = false
			c.set(d, now)
		}
	} else if c.current.Mode == backbone.Auto {
		if !c.current.Emergency {
			state = observed
			if at.After(c.switched) && c.direct.Update(observed, at) {
				d := c.current
				d.Emergency = true
				c.set(d, now)
			} else if !at.After(c.switched) {
				c.direct.Update("unknown", time.Time{})
			}
		} else if check != nil {
			// Do not mistake a successful canary inside WG for direct recovery.
			// Require independent reachability before a direct trial.
			if c.lastCheck.IsZero() || now.Sub(c.lastCheck) >= 12*time.Second {
				c.recordDirect(now, check())
			}
			state = "network_down"
			if !c.since.IsZero() {
				state = c.kind + "_recovering"
				if now.Sub(c.since) >= backbone.ReturnAfter {
					d := c.current
					d.Emergency = false
					c.set(d, now)
					state = "trial"
				}
			}
		} else {
			// A missing report or a new port map invalidates the entire
			// direct stability window, including its previously measured RTT.
			c.recordDirect(now, nil)
			c.lastCheck = time.Time{}
			state = "unknown"
			if observed == "ports_changed" {
				state = observed
			}
		}
	}
	if plan.Config.Paths[0] != c.current.Preferred && len(plan.Config.Paths) == 2 {
		plan.Config.Paths = []string{plan.Config.Paths[1], plan.Config.Paths[0]}
	}
	if !c.current.Emergency {
		// No production flows are using either path. A startup race must
		// not give the second standby three minutes of artificial priority.
		c.selector.PreferNow(c.current.Preferred, samples)
	} else if side == backbone.Exit {
		if _, ok := fromPeer(plan, word); ok {
			c.selector.PreferNow(peerRoute(word), samples)
		}
	}
	s := c.selector.Observe(plan, side, now, samples)
	s.Mode = c.current.Mode
	s.Preferred = c.current.Preferred
	s.Emergency = c.current.Emergency
	s.DirectHealth = state
	s.DirectRTT = c.directMS
	if !c.since.IsZero() {
		s.ReturnSeconds = max(0, int((backbone.ReturnAfter-now.Sub(c.since)+time.Second-1)/time.Second))
	}
	s.Route = backbone.Direct
	if s.Emergency {
		s.Route = s.Active
		if s.Route == "" {
			s.Route = "unavailable"
		}
	}
	s.PeerConfirmed = word != 0 && word == withRoute(c.current, s.Route)
	return s
}

// Keep tunnel availability, route selection and an actual end-to-end Edge
// probe separate. Earlier healthy observations can belong to a prior route.
func transportHealth(s backbone.Status, observed string, at, changed time.Time) string {
	if observed == "ports_changed" {
		return observed
	}
	if s.Route == "unavailable" {
		return "down"
	}
	if s.Emergency && !s.PeerConfirmed {
		return "checking"
	}
	if !at.IsZero() && !at.After(changed) {
		return "checking"
	}
	if at.IsZero() {
		return "unknown"
	}
	switch observed {
	case "healthy", "down":
		return observed
	default:
		return "checking"
	}
}
