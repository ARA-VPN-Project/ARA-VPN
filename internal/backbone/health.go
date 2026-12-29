package backbone

import "time"

type LaneStatus struct {
	Kind            string     `json:"kind"`
	State           string     `json:"state"`
	OuterUp         bool       `json:"outer_up"`
	WGUp            bool       `json:"wg_up"`
	Handshake       bool       `json:"handshake"`
	RTT             *float64   `json:"rtt_ms,omitempty"`
	MTU             int        `json:"mtu"`
	SuccessAt       *time.Time `json:"success_at,omitempty"`
	RecoverySeconds int        `json:"recovery_seconds,omitempty"`
}

type Status struct {
	Trial           bool              `json:"trial,omitempty"`
	TransportHealth string            `json:"transport_health,omitempty"`
	Slot            int               `json:"slot,omitempty"`
	Subnet          string            `json:"subnet,omitempty"`
	Port            int               `json:"wg_port,omitempty"`
	MTU             int               `json:"mtu,omitempty"`
	TCP             []int             `json:"tcp,omitempty"`
	UDP             []int             `json:"udp,omitempty"`
	SSHPeers        map[string]string `json:"ssh_peers,omitempty"`
	Name            string            `json:"name"`
	LinkID          string            `json:"link_id,omitempty"`
	Side            string            `json:"side"`
	Hash            string            `json:"hash"`
	At              time.Time         `json:"at"`
	Mode            string            `json:"mode"`
	Active          string            `json:"active"`
	Route           string            `json:"route"`
	Preferred       string            `json:"preferred"`
	DirectHealth    string            `json:"direct_health,omitempty"`
	DirectRTT       *float64          `json:"direct_rtt_ms,omitempty"`
	ReturnSeconds   int               `json:"return_seconds,omitempty"`
	Emergency       bool              `json:"emergency"`
	PeerConfirmed   bool              `json:"peer_confirmed"`
	AutoAvailable   bool              `json:"auto_available"`
	RescueSSH       bool              `json:"rescue_ssh"`
	Paths           []LaneStatus      `json:"paths"`
}

func (s Status) Fresh(now time.Time) bool {
	return !s.At.IsZero() && !s.At.After(now.Add(time.Second)) && now.Sub(s.At) <= StaleAfter
}

type Sample struct {
	Success, OuterUp, WGUp, Handshake bool
	RTT                               time.Duration
	MTU                               int
}

type laneHealth struct {
	last, stable time.Time
}

// PreferNow is used only for a deliberate priority change, for an idle
// standby, or to follow an authenticated Edge decision on the Exit. A
// healthy measurement is mandatory, including after a restart.
func (s *Selector) PreferNow(path string, samples map[string]Sample) {
	if samples[path].Success {
		s.active = path
	}
}

// Selector tracks both emergency paths even when ordinary traffic is direct.
// Route is reported separately so a healthy standby is never called in use.
type Selector struct {
	active string
	health map[string]laneHealth
}

func (s *Selector) Observe(plan Plan, side string, now time.Time, samples map[string]Sample) Status {
	if s.health == nil {
		s.health = map[string]laneHealth{}
	}
	p := plan.Config
	status := Status{Name: p.Name, Side: side, LinkID: p.LinkID, Hash: plan.Hash, At: now,
		Slot: p.Slot, Subnet: p.Subnet.String(), Port: p.Port, MTU: p.MTU, TCP: p.TCP, UDP: p.UDP, RescueSSH: p.RescueSSH}
	if p.RescueSSH && side == Edge && p.Subnet.IsValid() {
		status.SSHPeers = make(map[string]string)
		for _, lane := range p.Lanes(side) {
			status.SSHPeers[lane.Kind] = lane.ProbePeer.String()
		}
	}
	available := make(map[string]bool)
	for _, kind := range plan.Config.Paths {
		h := s.health[kind]
		m := samples[kind]
		row := LaneStatus{Kind: kind, State: "down", MTU: m.MTU, OuterUp: m.OuterUp, WGUp: m.WGUp, Handshake: m.Handshake}
		if m.Success {
			if h.stable.IsZero() || now.Sub(h.last) > ProbeEvery*2 {
				h.stable = now
			}
			h.last = now
			ms := float64(m.RTT.Microseconds()) / 1000
			row.RTT = &ms
			row.State = "healthy"
			available[kind] = true
		} else {
			h.stable = time.Time{}
			if !h.last.IsZero() && now.Sub(h.last) < FailureAfter {
				row.State = "suspect"
				available[kind] = kind == s.active
			}
		}
		if !h.last.IsZero() {
			at := h.last
			row.SuccessAt = &at
		}
		s.health[kind] = h
		status.Paths = append(status.Paths, row)
	}
	primary := plan.Config.Paths[0]
	if !available[s.active] {
		s.active = ""
		for _, kind := range plan.Config.Paths {
			if available[kind] {
				s.active = kind
				break
			}
		}
	} else if s.active != primary && available[primary] {
		stable := now.Sub(s.health[primary].stable)
		if stable >= ReturnAfter {
			s.active = primary
		} else {
			status.Paths[0].State = "recovering"
			status.Paths[0].RecoverySeconds = int((ReturnAfter - stable + time.Second - 1) / time.Second)
		}
	}
	status.Active = s.active
	return status
}
