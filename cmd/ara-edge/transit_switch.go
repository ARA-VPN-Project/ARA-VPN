package main

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"aravpn/core/health"
)

type transitAdapter struct {
	addr        string
	servicePort int
	network     string
	tracker     *health.Tracker
}

type transitSet struct {
	panel          localPanelSource
	linkID, exitID string
	maxAge         time.Duration
	adapters       map[string]transitAdapter
	approved       []string
	published      atomic.Pointer[transitView]
}

type transitAdapterStatus struct {
	ProfileID   string       `json:"profile_id"`
	ServicePort int          `json:"service_port,omitempty"`
	Network     string       `json:"network,omitempty"`
	State       health.State `json:"state"`
	ProbeAt     time.Time    `json:"probe_at"`
	ProbeMs     *float64     `json:"probe_ms,omitempty"`
	LastError   string       `json:"last_error,omitempty"`
}

type transitStatus struct {
	ApprovedProfileIDs []string               `json:"approved_profile_ids"`
	LinkID             string                 `json:"link_id"`
	Auto               bool                   `json:"auto"`
	Preferred          string                 `json:"preferred"`
	Active             string                 `json:"active"`
	Reason             string                 `json:"reason"`
	Adapters           []transitAdapterStatus `json:"adapters"`
}

// One published immutable view for routing and status. Never serialize
// socket addresses, credentials or probe response bodies in status.
type transitView struct {
	status              transitStatus
	state               health.State
	lastError, endpoint string
	probe               exitProbeMeasurement
}

func (s *transitSet) current(now time.Time) transitView {
	v := s.published.Load()
	if v == nil {
		return transitView{state: health.Unknown, status: transitStatus{LinkID: s.linkID, ApprovedProfileIDs: s.approved, Reason: "unavailable", Adapters: []transitAdapterStatus{}}}
	}
	out := *v
	if now.Sub(out.probe.at) > s.maxAge {
		out.endpoint, out.status.Active, out.status.Reason, out.lastError = "", "", "stale", "stale"
		out.state = health.Unknown
		out.status.Adapters = append([]transitAdapterStatus{}, v.status.Adapters...)
		for i := range out.status.Adapters {
			a := &out.status.Adapters[i]
			if a.State != health.Quarantined && a.State != health.Down {
				a.State = health.Unknown
			}
		}
	}
	return out
}

type transitObservation struct {
	at      time.Time
	elapsed time.Duration
	err     error
}

// All staged, selected adapters (including manual standby) traverse the
// same exit's canary in parallel. One failed path must not delay the
// others by N timeouts. Never retry a user's in-flight stream or packet.
func (s *transitSet) probe(ctx context.Context, e exitNode, to time.Duration, probe func(exitNode, time.Duration) error) {
	order, err := s.readOrder(ctx)
	if err != nil || e.ID != s.exitID || e.Backbone != nil {
		s.published.Store(&transitView{
			state: health.Unknown, lastError: "invalid_config", probe: exitProbeMeasurement{at: time.Now()},
			status: transitStatus{LinkID: s.linkID, ApprovedProfileIDs: s.approved, Reason: "invalid_config", Adapters: []transitAdapterStatus{}},
		})
		return
	}
	samples := make([]transitObservation, len(order.ids))
	var wg sync.WaitGroup
	for i, id := range order.ids {
		path := e
		path.SOCKSAddr = s.adapters[id].addr
		wg.Go(func() {
			start := time.Now()
			err := probe(path, to)
			at := time.Now()
			samples[i] = transitObservation{at: at, elapsed: at.Sub(start), err: err}
		})
	}
	wg.Wait()
	if ctx.Err() == nil {
		s.record(order, samples, time.Now())
	}
}

func (s *transitSet) record(order transitOrder, samples []transitObservation, now time.Time) {
	v := &transitView{status: transitStatus{LinkID: s.linkID, ApprovedProfileIDs: s.approved, Auto: order.automatic, Preferred: order.ids[0], Reason: "unavailable"}}
	for i, id := range order.ids {
		path := s.adapters[id]
		sample := samples[i]
		a := transitAdapterStatus{ProfileID: id, ProbeAt: sample.at, ServicePort: path.servicePort, Network: path.network}
		if sample.err == nil {
			path.tracker.RecordSuccess(sample.at)
			ms := float64(sample.elapsed) / float64(time.Millisecond)
			a.ProbeMs = &ms
		} else {
			kind := probeFailureKind(sample.err)
			path.tracker.RecordFailure(sample.at, kind, string(kind))
		}
		snap := path.tracker.Effective(now)
		a.State = snap.State
		if a.State != health.Healthy {
			a.LastError = string(snap.LastFailureKind)
		}
		v.status.Adapters = append(v.status.Adapters, a)
		if i == 0 {
			v.state, v.lastError = a.State, a.LastError
			v.probe = exitProbeMeasurement{at: a.ProbeAt, ms: a.ProbeMs}
			if a.State == health.Recovering {
				v.status.Reason = "recovering"
			}
		}
		if v.status.Active != "" || !a.State.EligibleForNewFlow() || (i != 0 && !order.automatic) {
			continue
		}
		v.state, v.lastError, v.endpoint = health.Healthy, "", path.addr
		v.probe = exitProbeMeasurement{at: a.ProbeAt, ms: a.ProbeMs}
		v.status.Active = id
		switch {
		case !order.automatic:
			v.status.Reason = "manual"
		case i == 0:
			v.status.Reason = "primary"
		case v.status.Adapters[0].State == health.Recovering:
			v.status.Reason = "recovering"
		default:
			v.status.Reason = "failover"
		}
	}
	s.published.Store(v)
}
