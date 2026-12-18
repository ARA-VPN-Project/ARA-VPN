package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// SOCKS5 UDP ASSOCIATE, RFC 1928 §§6–7. As for TCP, the trusted adapter
// is a local sing-box listener or a SOCKS peer inside a bound backbone.
// Only the adapter can receive datagrams from Edge. The already verified
// destination stays numeric and immutable for the life of this flow.
func (e exitNode) dialUDP(ctx context.Context, target netip.AddrPort, timeout time.Duration) (net.Conn, error) {
	if !target.IsValid() || target.Port() == 0 || target.Addr().Zone() != "" || target.Addr().Unmap().IsUnspecified() {
		return nil, errors.New("socks: invalid UDP destination")
	}
	target = netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var dialer net.Dialer
	if e.Backbone != nil {
		if err := bindTunnel(&dialer, e.Backbone.Interface); err != nil {
			return nil, err
		}
	}
	control, err := dialer.DialContext(ctx, "tcp", e.socksEndpoint())
	if err != nil {
		return nil, err
	}
	// Cancellation during method negotiation must also interrupt ReadFull.
	stop := context.AfterFunc(ctx, func() { _ = control.Close() })
	defer stop()
	relay, err := negotiateUDPRelay(control)
	if err != nil {
		_ = control.Close()
		return nil, err
	}
	// Reuse the dialer so SO_BINDTOIFINDEX applies to BOTH sockets.
	// A connected UDP socket admits replies from this relay alone.
	dialer.LocalAddr = &net.UDPAddr{IP: control.LocalAddr().(*net.TCPAddr).IP}
	packet, err := dialer.DialContext(ctx, "udp", relay.String())
	if err != nil {
		_ = control.Close()
		return nil, err
	}
	if !stop() {
		_ = packet.Close()
		_ = control.Close()
		return nil, ctx.Err()
	}
	c := &udpAssociation{Conn: packet, control: control, target: target}
	// RSV=0, FRAG=0, ATYP=IPv4 or IPv6. All datagrams have this header.
	c.header = []byte{0, 0, 0, 1}
	if target.Addr().Is6() {
		c.header[3] = 4
	}
	c.header = append(c.header, target.Addr().AsSlice()...)
	c.header = binary.BigEndian.AppendUint16(c.header, target.Port())
	go func() {
		// The lifetime of the relay is the lifetime of the control stream.
		// No more messages are valid here, including unsolicited bytes.
		var b [1]byte
		_, _ = control.Read(b[:])
		_ = c.Close()
	}()
	return c, nil
}

func negotiateUDPRelay(control net.Conn) (netip.AddrPort, error) {
	var zero netip.AddrPort
	if _, err := control.Write([]byte{5, 1, 0}); err != nil {
		return zero, err
	}
	var method [2]byte
	if _, err := io.ReadFull(control, method[:]); err != nil {
		return zero, err
	}
	if method != [2]byte{5, 0} {
		return zero, errors.New("socks: UDP method negotiation failed")
	}
	// Local source port is unknown until the relay has been allocated.
	if _, err := control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return zero, err
	}
	var reply [4]byte
	if _, err := io.ReadFull(control, reply[:]); err != nil {
		return zero, err
	}
	if reply[0] != 5 || reply[2] != 0 {
		return zero, errors.New("socks: invalid UDP associate response")
	}
	if reply[1] != 0 {
		return zero, fmt.Errorf("socks: UDP associate rejected, code %d", reply[1])
	}
	var addr [18]byte
	size := 4
	switch reply[3] {
	case 1:
	case 4:
		size = 16
	default:
		// Never resolve relay addresses over the host resolver.
		return zero, errors.New("socks: numeric UDP relay required")
	}
	if _, err := io.ReadFull(control, addr[:size+2]); err != nil {
		return zero, err
	}
	ip, _ := netip.AddrFromSlice(addr[:size])
	port := binary.BigEndian.Uint16(addr[size:])
	peer := control.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	// A wildcard bind means the control peer. Reject third-party relays
	// even on a trusted network to prevent unauthorised UDP redirection.
	if port == 0 || (!ip.Unmap().IsUnspecified() && ip.Unmap() != peer) {
		return zero, errors.New("socks: invalid UDP relay endpoint")
	}
	return netip.AddrPortFrom(peer, port), nil
}

type udpAssociation struct {
	net.Conn // connected UDP, also handles deadlines
	control  net.Conn
	target   netip.AddrPort
	header   []byte
	once     sync.Once
}

func (c *udpAssociation) Close() error {
	var err error
	c.once.Do(func() { err = errors.Join(c.Conn.Close(), c.control.Close()) })
	return err
}

func (c *udpAssociation) RemoteAddr() net.Addr { return net.UDPAddrFromAddrPort(c.target) }

// Neither IPv4 nor IPv6 without jumbograms exceeds this payload size.
const maxSOCKSDatagram = 65535 - 8

var socksFramePool = sync.Pool{New: func() any { return new([maxSOCKSDatagram]byte) }}

func (c *udpAssociation) Write(p []byte) (int, error) {
	// IPv4's limit includes the IP header. Refuse oversize writes atomically.
	limit := maxSOCKSDatagram
	if c.Conn.RemoteAddr().(*net.UDPAddr).IP.To4() != nil {
		limit -= 20
	}
	if len(p) > limit-len(c.header) {
		return 0, errors.New("socks: UDP packet too large")
	}
	frame := socksFramePool.Get().(*[maxSOCKSDatagram]byte)
	defer socksFramePool.Put(frame)
	copy(frame[:], c.header)
	copy(frame[len(c.header):], p)
	size := len(c.header) + len(p)
	n, err := c.Conn.Write(frame[:size])
	if err != nil {
		return 0, err
	}
	if n != size {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

func (c *udpAssociation) Read(p []byte) (int, error) {
	// Always read a complete packet, even if the caller's buffer is short.
	// Use a full-sized caller buffer directly to avoid retaining two buffers
	// per concurrently blocked read.
	frame := p
	if len(frame) < maxSOCKSDatagram {
		buf := socksFramePool.Get().(*[maxSOCKSDatagram]byte)
		defer socksFramePool.Put(buf)
		frame = buf[:]
	}
	for {
		n, err := c.Conn.Read(frame)
		if err != nil {
			return 0, err
		}
		// This checks RSV, FRAG, ATYP and the exact pinned IP and port.
		// Drop foreign sources and unsupported fragments without resetting
		// the caller's deadline.
		if !bytes.HasPrefix(frame[:n], c.header) {
			continue
		}
		if n-len(c.header) > len(p) {
			return 0, io.ErrShortBuffer
		}
		return copy(p, frame[len(c.header):n]), nil
	}
}
