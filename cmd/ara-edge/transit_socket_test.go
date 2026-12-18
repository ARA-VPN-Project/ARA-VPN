package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"aravpn/core/policy"
	"aravpn/internal/controlstore"
)

// Loopback fixture. The SOCKS server can CONNECT only to the fixture's
// private canary socket. UDP packets are verified by udpTestEcho before
// being forwarded to a separate private echo socket.
type transitSOCKSTestServer struct {
	net.Listener
	relay    *net.UDPConn
	canary   netip.AddrPort
	connects atomic.Int32
}

func testTransitSOCKS(t *testing.T, canary netip.AddrPort) *transitSOCKSTestServer {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &transitSOCKSTestServer{Listener: ln, relay: testUDPRelaySocket(t), canary: canary}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() { srv.handle(c) })
		}
	})
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	return srv
}

func (s *transitSOCKSTestServer) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	var greeting [3]byte
	if _, err := io.ReadFull(c, greeting[:]); err != nil || greeting != [3]byte{5, 1, 0} {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	var req [10]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return
	}
	reply := []byte{5, 0, 0, 1, 127, 0, 0, 1}
	if req == [10]byte{5, 3, 0, 1} {
		port := s.relay.LocalAddr().(*net.UDPAddr).AddrPort().Port()
		if _, err := c.Write(binary.BigEndian.AppendUint16(reply, port)); err == nil {
			_, _ = io.Copy(io.Discard, c)
		}
		return
	}
	connect := binary.BigEndian.AppendUint16([]byte{5, 1, 0, 1, 127, 0, 0, 1}, s.canary.Port())
	if !bytes.Equal(req[:], connect) {
		return
	}
	upstream, err := net.DialTimeout("tcp4", s.canary.String(), time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()
	_ = upstream.SetDeadline(time.Now().Add(3 * time.Second))
	s.connects.Add(1)
	if _, err := c.Write(binary.BigEndian.AppendUint16(reply, s.canary.Port())); err != nil {
		return
	}
	done := make(chan struct{})
	go func() { defer close(done); _, _ = io.Copy(upstream, c) }()
	_, _ = io.Copy(c, upstream)
	_ = c.Close()
	<-done
}

func TestTransitSocketFailoverTCPAndUDP(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target := ln.Addr().(*net.TCPAddr).AddrPort()
	server := &http.Server{ReadHeaderTimeout: 2 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/canary.txt" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, "CANARY")
	})}
	go server.Serve(ln)
	t.Cleanup(func() { _ = server.Close() })
	a, b := testTransitSOCKS(t, target), testTransitSOCKS(t, target)
	dp, s, store, link := testTransitWithEndpoints(t, a.Addr().String(), b.Addr().String(), target.String())
	echo := testUDPRelaySocket(t)
	udpTarget := echo.LocalAddr().(*net.UDPAddr).AddrPort()
	probe := func() {
		s.probe(context.Background(), dp.cfg.Exits[0], time.Second, dp.probeExit)
	}
	verify := func(selected *transitSOCKSTestServer) {
		t.Helper()
		for _, proto := range []policy.Protocol{policy.ProtoTCP, policy.ProtoUDP} {
			dest := target
			if proto == policy.ProtoUDP {
				dest = udpTarget
			}
			e, decision, err := dp.selectExitFor(policy.Destination{IP: dest.Addr(), Port: int(dest.Port()), Proto: proto}, "", "f")
			if selected == nil {
				if err == nil || e.socksEndpoint() != "" {
					t.Fatalf("unavailable route bypassed to %+v", e)
				}
				continue
			}
			if err != nil || e.ID != "f" || e.socksEndpoint() != selected.Addr().String() || decision.DNSScope != "exit:f" {
				t.Fatalf("unexpected selected %s route %+v %v", proto, e, err)
			}
			if proto == policy.ProtoTCP {
				before := selected.connects.Load()
				if err := dp.probeExit(e, time.Second); err != nil || selected.connects.Load() != before+1 {
					t.Fatalf("TCP did not traverse selected adapter: %v", err)
				}
				continue
			}
			c, err := e.dialUDP(context.Background(), udpTarget, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			request := []byte("transit")
			if _, err := c.Write(request); err != nil {
				t.Fatal(err)
			}
			want := udpTestEcho(t, selected.relay, echo, request)
			var reply [64]byte
			if n, err := c.Read(reply[:]); err != nil || !bytes.Equal(reply[:n], want) {
				t.Fatalf("UDP did not traverse selected adapter: %v", err)
			}
		}
	}
	probe()
	verify(a)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	probe()
	verify(b)
	pin := func(id string) {
		next, err := store.PlanLinkSelection(link, &id, controlstore.TransportOrder{})
		if err != nil {
			t.Fatal(err)
		}
		link, err = store.ApplyLinkSelection(link, next)
		if err != nil {
			t.Fatal(err)
		}
		probe()
	}
	pin("a")
	verify(nil)
	pin("b")
	verify(b)
	stale := *s.published.Load()
	stale.probe.at = time.Now().Add(-2 * s.maxAge)
	s.published.Store(&stale)
	verify(nil)
	probe()
	verify(b)
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	probe()
	verify(nil)
}
