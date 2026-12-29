package manager

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"time"
)

// Port-specific reachability can justify a direct trial. Only an Edge
// application probe can report an ARA adapter as healthy.
type directPort struct {
	kind string
	port int
}
type reachability map[directPort]time.Duration

// Require stability on the same ordinary endpoint. Two flapping listeners
// taking turns cannot together accumulate the three-minute return window.
func (c *control) recordDirect(now time.Time, responses reachability) {
	previous := c.windows
	if c.lastCheck.IsZero() || now.Sub(c.lastCheck) > 30*time.Second {
		previous = nil
	}
	c.windows = make(map[directPort]time.Time)
	c.since = time.Time{}
	c.directMS = nil
	c.kind = ""
	c.lastCheck = now
	for target, rtt := range responses {
		at := previous[target]
		if at.IsZero() {
			at = now
		}
		c.windows[target] = at
		ms := float64(rtt.Microseconds()) / 1000
		if c.since.IsZero() || at.Before(c.since) || at.Equal(c.since) && ms < *c.directMS {
			c.kind = target.kind
			c.since = at
			c.directMS = &ms
		}
	}
}

// Hysteria2 is the UDP transport in ARA transit plans. Ask its existing
// QUIC listener for version negotiation (RFC 9000 sections 6, 15, 17.2.1).
// No credentials, requests or application data are sent. A VN response
// is not authenticated. It cannot change a plan or grant adapter health.
const probeVersion = 0x0a0a0a0a

func quicQuestion() ([]byte, error) {
	b := make([]byte, 1200)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	b[0] = 0xc0
	binary.BigEndian.PutUint32(b[1:5], probeVersion)
	b[5], b[18] = 12, 12
	return b, nil
}
func quicReply(q, b []byte) bool {
	if len(q) != 1200 || len(b) < 35 || (len(b)-31)%4 != 0 || b[0]&0x80 == 0 || binary.BigEndian.Uint32(b[1:5]) != 0 ||
		b[5] != 12 || b[18] != 12 || !bytes.Equal(b[6:18], q[19:31]) || !bytes.Equal(b[19:31], q[6:18]) {
		return false
	}
	supported := false
	for i := 31; i < len(b); i += 4 {
		v := binary.BigEndian.Uint32(b[i : i+4])
		if v == probeVersion || v == 0 {
			return false
		}
		if v == 1 || v == 0x6b3343cf {
			supported = true
		}
	}
	return supported
}
