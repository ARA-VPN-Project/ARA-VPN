package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"time"

	"aravpn/core/limits"
	"aravpn/core/policy"
	"aravpn/internal/transport"
)

const (
	packetIdle = 90 * time.Second
	packetMax  = 65485
)

var errPacket = errors.New("invalid or unsupported VLESS UDP frame")

// One VLESS connection represents one destination. Accept Xray's single
// UDP mux stream only. Never let a Keep frame switch target or session.
type packetStream struct {
	net.Conn
	xudp    bool
	first   bool
	session uint16
	host    string
	port    int
}

func (s *packetStream) readMeta() error {
	var size [2]byte
	if _, err := io.ReadFull(s.Conn, size[:]); err != nil {
		return err
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	var buf [272]byte
	if n < 4 || n > len(buf) {
		return errPacket
	}
	m := buf[:n]
	if _, err := io.ReadFull(s.Conn, m); err != nil {
		return err
	}
	id := binary.BigEndian.Uint16(m)
	if s.first {
		if m[2] != 1 || n < 5 {
			return errPacket
		}
		s.session = id
	} else if id != s.session || m[2] != 2 {
		return errPacket
	}
	if m[3] != 1 {
		return errPacket
	}
	if n > 4 {
		if m[4] != 2 {
			return errPacket
		}
		r := bytes.NewReader(m[5:])
		h, p, err := transport.ReadTarget(r)
		if err != nil || p == 0 || h == "" || (r.Len() != 0 && !(s.first && r.Len() == 8)) {
			return errPacket
		}
		if s.first {
			s.host, s.port = h, p
		} else if h != s.host || p != s.port {
			return errPacket
		}
	}
	return nil
}

func (s *packetStream) Read(b []byte) (int, error) {
	if s.xudp && !s.first {
		if err := s.readMeta(); err != nil {
			return 0, err
		}
	}
	s.first = false
	var size [2]byte
	if _, err := io.ReadFull(s.Conn, size[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n == 0 || n > packetMax || n > len(b) {
		return 0, errPacket
	}
	return io.ReadFull(s.Conn, b[:n])
}
func (s *packetStream) Write(b []byte) (int, error) {
	if len(b) == 0 || len(b) > packetMax {
		return 0, errPacket
	}
	var frame [8]byte
	header := frame[6:]
	if s.xudp {
		header = frame[:]
		header[1] = 4
		binary.BigEndian.PutUint16(header[2:4], s.session)
		header[4], header[5] = 2, 1
	}
	binary.BigEndian.PutUint16(frame[6:], uint16(len(b)))
	if _, err := writeAll(s.Conn, header); err != nil {
		return 0, err
	}
	return writeAll(s.Conn, b)
}

// Keep packet boundaries even across a quota batch rollover. A small
// remaining budget must leave credit for the reply, so retry at exact size.
func (e *enforcer) writePacket(dst io.Writer, b []byte) (int64, error) {
	n := int64(len(b))
	if n == 0 || n > packetMax {
		return 0, errPacket
	}
	if err := e.packetCtx.Err(); err != nil {
		return 0, err
	}
	now := time.Now()
	if e.batch == nil || e.batchReserved-e.batchUsed < n {
		if err := e.closeBatch(now); err != nil {
			return 0, err
		}
		if err := e.reserveBytes(now, max(n, 32*1024), n); err != nil {
			return 0, err
		}
	}
	if pool := e.profilePool; pool != nil {
		if err := pool.takePacket(e, n); err != nil {
			return 0, err
		}
	}
	written, err := dst.Write(b)
	e.batchUsed += int64(written)
	if written != len(b) && err == nil {
		err = io.ErrShortWrite
	}
	if e.batchUsed == e.batchReserved {
		err = errors.Join(err, e.closeBatch(time.Now()))
	}
	return int64(written), err
}
func (p *profilePool) takePacket(e *enforcer, n int64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.ensureLocked(e); err != nil {
		return err
	}
	h := p.helper
	if h.profileGranted-h.batchUsed < n && h.batchUsed > 0 {
		if err := h.closeProfileGrant(); err != nil {
			return err
		}
		if err := p.ensureLocked(e); err != nil {
			return err
		}
	}
	if h.profileGranted-h.batchUsed < n {
		return errors.New("insufficient profile credit for datagram")
	}
	h.batchUsed += n
	return nil
}

func (dp *edgeDatapath) openPacketSlot(id string) bool {
	dp.mu.Lock()
	defer dp.mu.Unlock()
	if dp.udpTotal >= 512 || dp.udpCounts[id] >= 64 {
		return false
	}
	if dp.udpCounts == nil {
		dp.udpCounts = make(map[string]int)
	}
	dp.udpCounts[id]++
	dp.udpTotal++
	return true
}
func (dp *edgeDatapath) closePacketSlot(id string) {
	dp.mu.Lock()
	defer dp.mu.Unlock()
	dp.udpCounts[id]--
	if dp.udpCounts[id] == 0 {
		delete(dp.udpCounts, id)
	}
	dp.udpTotal--
}

func (dp *edgeDatapath) servePackets(c net.Conn, dev deviceAuth, host string, port int, pin string, xudp bool) {
	if !dp.openPacketSlot(dev.DeviceID) {
		return
	}
	defer dp.closePacketSlot(dev.DeviceID)
	s := &packetStream{Conn: c, xudp: xudp, first: true, host: host, port: port}
	if xudp {
		if err := s.readMeta(); err != nil {
			return
		}
	}
	dp.serveDatagrams(c, s, dev, s.host, s.port, pin)
}

// Both wire formats keep identity, deadlines and the pinned profile port on
// the accepted TLS connection. Only datagram framing differs.
func (dp *edgeDatapath) serveDatagrams(c, stream net.Conn, dev deviceAuth, host string, port int, pin string) {
	if port <= 0 || port > 65535 || host == "" {
		return
	}
	dest := policy.Destination{Port: port, Proto: policy.ProtoUDP}
	ip, err := netip.ParseAddr(host)
	if err == nil {
		if ip.Zone() != "" {
			return
		}
		dest.IP = ip.Unmap()
	} else {
		if _, err := canonicalName(host); err != nil {
			return
		}
		dest.Domain = host
	}
	exit, _, err := dp.selectExitFor(dest, dev.DeviceID, pin)
	if err != nil {
		return
	}
	if dest.Domain != "" {
		verified, err := dp.resolveViaExit(exit, host)
		if err != nil {
			return
		}
		ip = verified[0]
	}
	peer, err := exit.dialUDP(context.Background(), netip.AddrPortFrom(ip.Unmap(), uint16(port)), 5*time.Second)
	if err != nil {
		log.Print("Edge UDP: exit association unavailable")
		return
	}
	defer peer.Close()
	if !dp.attachPeer(c, peer) {
		return
	}
	key, portKey, release := dp.beginFlow(c, dev.DeviceID, pin)
	defer release()
	pool := dp.acquireProfilePool(dev.DeviceID, portKey)
	if pool != nil {
		defer pool.release()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Both directions renew the same idle deadline. Closing either end
	// must interrupt the other, including a rate-limited sender.
	refresh := func() {
		until := time.Now().Add(packetIdle)
		_ = peer.SetDeadline(until)
		_ = c.SetDeadline(until)
	}
	refresh()
	done := make(chan struct{}, 2)
	pump := func(src, dst net.Conn, dir limits.Direction) {
		defer func() { done <- struct{}{} }()
		e := enforcer{dp: dp, deviceID: dev.DeviceID, dir: dir, exitRole: exit.Role, localKey: key, profilePort: portKey, profilePool: pool, packetCtx: ctx}
		defer func() {
			if e.closeBatch(time.Now()) != nil {
				log.Print("Edge UDP: quota checkpoint failed")
			}
		}()
		buf := make([]byte, 65535)
		for {
			n, err := src.Read(buf)
			if err != nil || n == 0 || n > packetMax {
				return
			}
			if _, ok := dp.identityFor(c); !ok {
				return
			}
			current, ok := dp.lookupUUID(uuidBytes(dev.UUID))
			if !ok || current.DeviceID != dev.DeviceID || current.SubID != dev.SubID {
				return
			}
			written, err := e.pass(dst, buf[:n])
			if dir == limits.Download {
				dp.downloadBytes.Add(uint64(written))
			} else {
				dp.uploadBytes.Add(uint64(written))
			}
			if err != nil {
				return
			}
			refresh()
		}
	}
	go pump(stream, peer, limits.Upload)
	go pump(peer, stream, limits.Download)
	<-done
	cancel()
	_ = c.Close()
	_ = peer.Close()
	<-done
}
