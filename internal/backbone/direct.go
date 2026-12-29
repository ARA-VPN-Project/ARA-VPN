package backbone

import (
	"encoding/json"
	"io"
	"slices"
	"time"
)

// DirectReport contains only diagnostics and service ports from the
// approved, currently selected adapters. Legacy descriptors have no ports.
type DirectReport struct {
	State      string
	At         time.Time
	TCP, UDP   []int
	pinned     bool
	pinNetwork string
	pinPort    int
}

// RecoveryPorts restricts direct tests to services approved locally and
// eligible in the current Edge policy. An excluded adapter coming back
// must never pull a manually pinned link off a working emergency route.
func (r DirectReport) RecoveryPorts(p Pair) (tcp, udp []int) {
	if (r.State != "healthy" && r.State != "down") || !r.CoveredBy(p) {
		return nil, nil
	}
	if r.pinned {
		switch {
		case r.pinNetwork == "tcp" && slices.Contains(p.TCP, r.pinPort):
			return []int{r.pinPort}, nil
		case r.pinNetwork == "udp" && slices.Contains(p.UDP, r.pinPort):
			return nil, []int{r.pinPort}
		case r.pinNetwork == "" && len(p.TCP)+len(p.UDP) == 1:
			return p.TCP, p.UDP
		}
		return nil, nil
	}
	if len(r.TCP)+len(r.UDP) > 0 {
		return r.TCP, r.UDP
	}
	// A legacy deployment can lack service port metadata altogether.
	return p.TCP, p.UDP
}

func (r DirectReport) CoveredBy(p Pair) bool {
	for _, port := range r.TCP {
		if !slices.Contains(p.TCP, port) {
			return false
		}
	}
	for _, port := range r.UDP {
		if !slices.Contains(p.UDP, port) {
			return false
		}
	}
	return true
}
func DirectObservation(r io.Reader, link string, now time.Time) (string, time.Time) {
	report := ReadDirectReport(r, link, now)
	return report.State, report.At
}

// Read only the non-sensitive canary results for one specific link. An old
// status file, an unconfigured exit, and a missing adapter cannot prove a
// network failure. In particular a revoked profile is never resurrected.
func ReadDirectReport(r io.Reader, link string, now time.Time) DirectReport {
	var v struct {
		At    time.Time `json:"generated_at"`
		Nodes []struct {
			Transit *struct {
				Link      string `json:"link_id"`
				Reason    string `json:"reason"`
				Active    string `json:"active"`
				Preferred string `json:"preferred"`
				Auto      bool   `json:"auto"`
				Adapters  []struct {
					Profile string    `json:"profile_id"`
					Port    int       `json:"service_port"`
					Network string    `json:"network"`
					At      time.Time `json:"probe_at"`
					State   string    `json:"state"`
				} `json:"adapters"`
			} `json:"transit"`
		} `json:"nodes"`
	}
	stale := func(t time.Time) bool { return t.IsZero() || t.After(now.Add(time.Second)) || now.Sub(t) > StaleAfter }
	unknown := DirectReport{State: "unknown"}
	report := DirectReport{}
	complete := true
	d := json.NewDecoder(io.LimitReader(r, 4<<20))
	if link == "" || d.Decode(&v) != nil || d.Decode(new(any)) != io.EOF || stale(v.At) {
		return unknown
	}
	state := "unknown"
	var at time.Time
	found := false
	for _, n := range v.Nodes {
		t := n.Transit
		if t == nil || t.Link != link {
			continue
		}
		if found || len(t.Adapters) == 0 || len(t.Adapters) > 8 || t.Preferred == "" || t.Reason == "invalid_config" || t.Reason == "stale" {
			return unknown
		}
		found = true
		seen := map[string]bool{}
		activeOK := false
		state = "down"
		for _, a := range t.Adapters {
			if a.Profile == "" || seen[a.Profile] || stale(a.At) {
				return unknown
			}
			seen[a.Profile] = true
			switch {
			case a.Port == 0 && a.Network == "":
				complete = false
			case a.Port < 1 || a.Port > 65535:
				return unknown
			case a.Network == "tcp":
				report.TCP = append(report.TCP, a.Port)
			case a.Network == "udp":
				report.UDP = append(report.UDP, a.Port)
			default:
				return unknown
			}
			if !t.Auto {
				if a.Profile != t.Preferred {
					continue
				}
				report.pinned, report.pinNetwork, report.pinPort = true, a.Network, a.Port
			}
			if at.IsZero() || a.At.Before(at) {
				at = a.At
			}
			switch a.State {
			case "healthy":
				activeOK = activeOK || a.Profile == t.Active
				state = "healthy"
			case "down":
			default:
				if state != "healthy" {
					state = "unknown"
				}
			}
		}
		if !seen[t.Preferred] || t.Active != "" && !activeOK || state == "healthy" && !activeOK {
			return unknown
		}
	}
	if !complete {
		report.TCP = nil
		report.UDP = nil
	}
	slices.Sort(report.TCP)
	slices.Sort(report.UDP)
	report.State, report.At = state, at
	return report
}

// A successful canary routed over WireGuard says nothing about the native
// path. A separate reachability check or an explicit retry is required.
type DirectGate struct {
	Emergency              bool
	firstFailure, previous time.Time
}

func (g *DirectGate) Update(state string, at time.Time) bool {
	if g.Emergency {
		return true
	}
	if state != "down" || at.IsZero() {
		g.firstFailure = time.Time{}
		g.previous = time.Time{}
		return false
	}
	if g.firstFailure.IsZero() || at.Before(g.previous) || at.Sub(g.previous) > StaleAfter {
		g.firstFailure = at
	}
	g.previous = at
	g.Emergency = at.Sub(g.firstFailure) >= FailureAfter
	return g.Emergency
}
