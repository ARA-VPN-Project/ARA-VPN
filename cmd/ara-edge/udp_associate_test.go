package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"aravpn/internal/backbone"
)

func testUDPRelaySocket(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return c
}

// SOCKS control peer. Keep the stream open after the handshake so tests
// can verify that the TCP and UDP lifetimes actually follow one another.
func testUDPControl(t *testing.T, reply []byte) (exitNode, <-chan net.Conn) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if err := ln.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	accepted := make(chan net.Conn, 1)
	go func() {
		defer close(accepted)
		ctrl, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() {
			if ctrl != nil {
				_ = ctrl.Close()
			}
		}()
		_ = ctrl.SetDeadline(time.Now().Add(4 * time.Second))
		var greeting [3]byte
		if _, err := io.ReadFull(ctrl, greeting[:]); err != nil || greeting != [3]byte{5, 1, 0} {
			return
		}
		if _, err := ctrl.Write([]byte{5, 0}); err != nil {
			return
		}
		var req [10]byte
		if _, err := io.ReadFull(ctrl, req[:]); err != nil || req != [10]byte{5, 3, 0, 1} {
			return
		}
		if len(reply) > 0 {
			if _, err := ctrl.Write(reply); err != nil {
				return
			}
		}
		accepted <- ctrl
		ctrl = nil
	}()
	return exitNode{SOCKSAddr: ln.Addr().String()}, accepted
}

func testUDPAssociation(t *testing.T, target string, wildcard bool) (net.Conn, net.Conn, *net.UDPConn) {
	t.Helper()
	udp := testUDPRelaySocket(t)
	reply := []byte{5, 0, 0, 1, 127, 0, 0, 1}
	if wildcard {
		reply = []byte{5, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	}
	reply = binary.BigEndian.AppendUint16(reply, udp.LocalAddr().(*net.UDPAddr).AddrPort().Port())
	e, accepted := testUDPControl(t, reply)
	conn, err := e.dialUDP(context.Background(), netip.MustParseAddrPort(target), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	ctl := <-accepted
	if ctl == nil {
		t.Fatal("SOCKS association failed")
	}
	t.Cleanup(func() { _ = ctl.Close() })
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn, ctl, udp
}

func TestUDPAssociatePacketBoundariesAndSource(t *testing.T) {
	for _, tc := range []struct {
		target   string
		header   []byte
		wildcard bool
	}{
		{"192.0.2.1:443", []byte{0, 0, 0, 1, 192, 0, 2, 1, 1, 187}, false},
		{"[2001:db8::1]:3478", []byte{0, 0, 0, 4, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 13, 150}, true},
	} {
		t.Run(tc.target, func(t *testing.T) {
			conn, ctrl, relay := testUDPAssociation(t, tc.target, tc.wildcard)
			if conn.RemoteAddr().String() != tc.target {
				t.Fatal(conn.RemoteAddr())
			}
			rogue := testUDPRelaySocket(t)
			if n, err := conn.Write(make([]byte, 65535)); n != 0 || err == nil {
				t.Fatal("oversized datagram was accepted")
			}
			for i, payload := range [][]byte{[]byte("first"), []byte{0, 0, 42, 255}, nil, bytes.Repeat([]byte{1}, 1400)} {
				if n, err := conn.Write(payload); err != nil || n != len(payload) {
					t.Fatalf("write: %d %v", n, err)
				}
				frame := make([]byte, 2048)
				n, src, err := relay.ReadFromUDP(frame)
				if err != nil {
					t.Fatal(err)
				}
				frame = frame[:n]
				if !bytes.Equal(frame, append(bytes.Clone(tc.header), payload...)) {
					t.Fatal("bad encapsulation or split UDP write")
				}
				send := func(from *net.UDPConn, packet []byte) {
					t.Helper()
					if _, err := from.WriteToUDP(packet, src); err != nil {
						t.Fatal(err)
					}
				}
				if i == 0 {
					send(rogue, append(bytes.Clone(tc.header), 9))
					send(relay, []byte{0, 0, 0, 1})
					for _, idx := range []int{0, 1, 2, 3, 4, len(tc.header) - 1} {
						bad := append(bytes.Clone(tc.header), 9)
						bad[idx] ^= 1
						send(relay, bad)
					}
				}
				send(relay, frame)
				buf := make([]byte, 65535)
				if i%2 == 1 {
					buf = buf[:2048]
				}
				n, err = conn.Read(buf)
				if err != nil || !bytes.Equal(buf[:n], payload) {
					t.Fatalf("unexpected datagram %d (%d bytes): %v", i, n, err)
				}
				if i == 0 {
					send(relay, frame)
					if n, err := conn.Read(buf[:1]); n != 0 || !errors.Is(err, io.ErrShortBuffer) {
						t.Fatalf("short buffer: %d, %v", n, err)
					}
				}
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := ctrl.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("control stream not released: %v", err)
			}
		})
	}
}

func TestUDPAssociateControlEOF(t *testing.T) {
	conn, ctrl, _ := testUDPAssociation(t, "192.0.2.2:53", false)
	if err := ctrl.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 32)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected UDP closure on control EOF, got %v", err)
	}
}

func TestUDPAssociateRefusesUnsafeRelay(t *testing.T) {
	for name, reply := range map[string][]byte{
		"wrong-ip":  {5, 0, 0, 1, 192, 0, 2, 2, 1, 1},
		"domain":    {5, 0, 0, 3, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 1, 1},
		"zero-port": {5, 0, 0, 1, 127, 0, 0, 1, 0, 0},
		"refused":   {5, 7, 0, 1, 127, 0, 0, 1, 1, 1},
		"version":   {4, 0, 0, 1, 127, 0, 0, 1, 1, 1},
		"rsv":       {5, 0, 1, 1, 127, 0, 0, 1, 1, 1},
		"stall":     nil,
	} {
		t.Run(name, func(t *testing.T) {
			e, accepted := testUDPControl(t, reply)
			timeout := 2 * time.Second
			if name == "stall" {
				timeout = 200 * time.Millisecond
			}
			conn, err := e.dialUDP(context.Background(), netip.MustParseAddrPort("192.0.2.4:53"), timeout)
			if err == nil {
				_ = conn.Close()
				t.Fatal("unsafe associate succeeded")
			}
			ctl := <-accepted
			if ctl == nil {
				t.Fatal("expected a control handshake")
			}
			defer ctl.Close()
			// Closing before receiving an invalid response body can trigger RST.
			if _, err := ctl.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
				t.Fatalf("control leaked on failure: %v", err)
			}
		})
	}
}

func TestUDPAssociateNoBackboneBypass(t *testing.T) {
	relay := testUDPRelaySocket(t)
	reply := binary.BigEndian.AppendUint16([]byte{5, 0, 0, 1, 127, 0, 0, 1}, relay.LocalAddr().(*net.UDPAddr).AddrPort().Port())
	e, _ := testUDPControl(t, reply)
	e.Backbone = &backbone.Binding{Interface: "missing-tunnel", Protocol: "wireguard", SOCKSAddr: e.SOCKSAddr}
	conn, err := e.dialUDP(context.Background(), netip.MustParseAddrPort("192.0.2.5:53"), time.Second)
	if err == nil {
		_ = conn.Close()
		t.Fatal("used unbound adapter despite missing tunnel")
	}
}
