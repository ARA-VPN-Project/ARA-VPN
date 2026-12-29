//go:build linux

package manager

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"aravpn/internal/backbone"
	"golang.org/x/sys/unix"
)

// This small echo exchange only runs inside WireGuard. Both kernel AllowedIPs
// and the pair firewall restrict it to a single peer. The hash identifies the
// reviewed public plan. Neither control endpoint accepts commands or routes.
const (
	minProbe         = 64
	request     byte = 1
	answer      byte = 2
	probeBudget      = 1100 * time.Millisecond
)

type reply struct {
	id        [16]byte
	selection uint32
	size      int
}
type monitor struct {
	lane      backbone.Lane
	hash      []byte
	peer      netip.AddrPort
	socket    *net.UDPConn
	responses chan reply
	local     *atomic.Uint32
	mtu       int
	fullAt    time.Time
}

func openMonitor(ctx context.Context, n *network, l backbone.Lane, local *atomic.Uint32) (*monitor, error) {
	hash, err := hex.DecodeString(n.plan.Hash)
	if err != nil {
		return nil, err
	}
	port := uint16(n.plan.Config.Port + 2)
	lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
		var e error
		err := c.Control(func(fd uintptr) {
			e = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, l.WG)
			if e == nil {
				e = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
			}
		})
		return errors.Join(e, err)
	}}
	c, err := lc.ListenPacket(ctx, "udp4", netip.AddrPortFrom(l.ProbeIP, port).String())
	if err != nil {
		return nil, err
	}
	mtu, _ := n.plan.Config.MaxMTU(l, n.mtu)
	m := &monitor{lane: l, hash: hash, peer: netip.AddrPortFrom(l.ProbePeer, port), socket: c.(*net.UDPConn), responses: make(chan reply, 8), local: local, mtu: mtu}
	go m.serve()
	return m, nil
}

func (m *monitor) serve() {
	buf := make([]byte, 1500)
	for {
		n, addr, err := m.socket.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if addr != m.peer || n < minProbe || n > 1408-28 || string(buf[:4]) != "ARA1" || !bytes.Equal(buf[8:40], m.hash) {
			continue
		}
		switch buf[4] {
		case request:
			buf[4] = answer
			state := m.local.Load()
			buf[5], buf[6], buf[7] = byte(state), byte(state>>8), byte(state>>16)
			// A response can arrive long after our own transmit deadline.
			_ = m.socket.SetWriteDeadline(time.Now().Add(probeBudget))
			_, _ = m.socket.WriteToUDPAddrPort(buf[:n], addr)
		case answer:
			response := reply{size: n, id: [16]byte(buf[40:56]), selection: uint32(buf[5]) | uint32(buf[6])<<8 | uint32(buf[7])<<16}
			select {
			case m.responses <- response:
			default:
			}
		}
	}
}
func (m *monitor) exchange(ctx context.Context, size int) (uint32, time.Duration, bool) {
	payload := make([]byte, size)
	copy(payload, "ARA1")
	payload[4] = request
	copy(payload[8:], m.hash)
	if _, err := rand.Read(payload[40:56]); err != nil {
		return 0, 0, false
	}
	start := time.Now()
	_ = m.socket.SetWriteDeadline(start.Add(probeBudget))
	if _, err := m.socket.WriteToUDPAddrPort(payload, m.peer); err != nil {
		return 0, 0, false
	}
	timer := time.NewTimer(probeBudget)
	defer timer.Stop()
	for {
		select {
		case r := <-m.responses:
			if size == r.size && bytes.Equal(payload[40:56], r.id[:]) {
				return r.selection, time.Since(start), true
			}
		case <-timer.C:
			return 0, 0, false
		case <-ctx.Done():
			return 0, 0, false
		}
	}
}

func isUp(name string) bool {
	dev, err := net.InterfaceByName(name)
	return err == nil && dev.Flags&net.FlagUp != 0
}
func handshake(ctx context.Context, name string) bool {
	raw, err := execTool(ctx, nil, wg, "show", name, "latest-handshakes")
	fields := strings.Fields(string(raw))
	if err != nil || len(fields) != 2 {
		return false
	}
	stamp, err := strconv.ParseInt(fields[1], 10, 64)
	d := time.Since(time.Unix(stamp, 0))
	return err == nil && stamp > 0 && d >= 0 && d < 3*time.Minute
}

type measurement struct {
	sample backbone.Sample
	peer   uint32
}

func (m *monitor) measure(ctx context.Context, verifyMTU bool) measurement {
	s := backbone.Sample{OuterUp: isUp(m.lane.Outer), WGUp: isUp(m.lane.WG), MTU: m.mtu}
	if !s.OuterUp || !s.WGUp {
		m.fullAt = time.Time{}
		return measurement{sample: s}
	}
	// A full datagram in both directions on both idle paths every three
	// seconds is expensive on metered hosts. Keep the heartbeat interval,
	// recheck the full MTU each minute, and always do so for a trial,
	// a failed primary, a missed probe or an active emergency.
	if !verifyMTU && !m.fullAt.IsZero() && time.Since(m.fullAt) < time.Minute {
		if response, rtt, ok := m.exchange(ctx, minProbe); ok {
			s.Success, s.Handshake, s.RTT = true, true, rtt
			return measurement{sample: s, peer: response}
		}
		m.fullAt = time.Time{}
		s.Handshake = handshake(ctx, m.lane.WG)
		return measurement{sample: s}
	}
	m.fullAt = time.Time{}
	// Require a full-size reply, including after a path MTU change. If a
	// small probe succeeds, retry the same size once before stepping down.
	// This avoids lowering the MTU during staggered startup or isolated loss.
	sizes := []int{m.mtu, m.mtu}
	for _, v := range []int{1360, 1328, 1280} {
		if v < m.mtu {
			sizes = append(sizes, v)
		}
	}
	for i, size := range sizes {
		response, rtt, ok := m.exchange(ctx, size-28)
		if !ok {
			if i == 0 {
				// Do not wait for four full timeouts on an unavailable standby.
				if _, _, ok := m.exchange(ctx, minProbe); !ok {
					break
				}
			}
			continue
		}
		if size != m.mtu {
			if err := execute(ctx, ip, "link", "set", "dev", m.lane.WG, "mtu", strconv.Itoa(size)); err != nil {
				break
			}
			s.MTU = size
			m.mtu = size
		}
		m.fullAt = time.Now()
		s.Handshake = true
		s.Success = true
		s.RTT = rtt
		return measurement{sample: s, peer: response}
	}
	s.Handshake = handshake(ctx, m.lane.WG)
	return measurement{sample: s}
}

func measureAll(ctx context.Context, monitors []*monitor, verifyMTU bool) (map[string]backbone.Sample, uint32) {
	var group sync.WaitGroup
	results := make([]measurement, len(monitors))
	for i, m := range monitors {
		group.Go(func() { results[i] = m.measure(ctx, verifyMTU) })
	}
	group.Wait()
	samples := map[string]backbone.Sample{}
	var peer uint32
	for i, res := range results {
		samples[monitors[i].lane.Kind] = res.sample
		if res.sample.Success && peer == 0 {
			peer = res.peer
		}
	}
	return samples, peer
}
