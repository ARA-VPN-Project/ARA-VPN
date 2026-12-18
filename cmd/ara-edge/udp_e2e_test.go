package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"aravpn/core/limits"
	"aravpn/core/policy"
)

// A post-TLS access stream. VLESS uses command 2. A two-byte initial reply
// alone is not evidence that the datagram reached its destination.
func udpTestIngressPipe(t *testing.T, dp *edgeDatapath, pin string) (net.Conn, <-chan struct{}) {
	t.Helper()
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		dp.handleAccess(b, pin)
	}()
	t.Cleanup(func() {
		_ = a.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("UDP handler leaked after closing client")
		}
	})
	_ = a.SetDeadline(time.Now().Add(4 * time.Second))
	return a, done
}

func vlessUDPTestHeader(id string, port uint16, domain string) []byte {
	uuid := uuidBytes(id)
	h := append([]byte{0}, uuid[:]...)
	h = append(h, 0, 2)
	h = binary.BigEndian.AppendUint16(h, port)
	if domain == "" {
		return append(h, 1, 127, 0, 0, 1)
	}
	h = append(h, 2, byte(len(domain)))
	return append(h, domain...)
}

// One request goes through both real UDP sockets. The controlled SOCKS
// peer only forwards to our known loopback echo address (never to an
// address selected by the code under test).
func udpTestEcho(t *testing.T, relay, echo *net.UDPConn, request []byte) []byte {
	t.Helper()
	server := echo.LocalAddr().(*net.UDPAddr)
	header := binary.BigEndian.AppendUint16([]byte{0, 0, 0, 1, 127, 0, 0, 1}, uint16(server.Port))
	frame := make([]byte, 65535)
	n, client, err := relay.ReadFromUDP(frame)
	if err != nil || !bytes.Equal(frame[:n], append(bytes.Clone(header), request...)) {
		t.Fatalf("unexpected SOCKS destination or datagram (%d bytes): %v", n, err)
	}
	if _, err := relay.WriteToUDP(frame[len(header):n], server); err != nil {
		t.Fatal(err)
	}
	n, from, err := echo.ReadFromUDP(frame)
	if err != nil || from.AddrPort() != relay.LocalAddr().(*net.UDPAddr).AddrPort() || !bytes.Equal(frame[:n], request) {
		t.Fatalf("echo received invalid packet or direct bypass (%d bytes): %v", n, err)
	}
	// An extra marker makes upload and download charges distinguishable.
	if _, err := echo.WriteToUDP(append([]byte{42}, frame[:n]...), from); err != nil {
		t.Fatal(err)
	}
	n, from, err = relay.ReadFromUDP(frame)
	if err != nil || from.AddrPort() != server.AddrPort() {
		t.Fatalf("missing echo reply: %v", err)
	}
	if _, err := relay.WriteToUDP(append(header, frame[:n]...), client); err != nil {
		t.Fatal(err)
	}
	return frame[:n]
}

func TestVLESSUDPEchoAndAccounting(t *testing.T)  { testUDPEchoAndAccounting(t, false) }
func TestTrojanUDPEchoAndAccounting(t *testing.T) { testUDPEchoAndAccounting(t, true) }
func testUDPEchoAndAccounting(t *testing.T, trojan bool) {
	for _, pin := range []string{"", "fixed"} {
		name := "rules"
		if pin != "" {
			name = pin
		}
		t.Run(name, func(t *testing.T) {
			relay, echo := testUDPRelaySocket(t), testUDPRelaySocket(t)
			bind := binary.BigEndian.AppendUint16([]byte{5, 0, 0, 1, 127, 0, 0, 1}, uint16(relay.LocalAddr().(*net.UDPAddr).Port))
			endpoint, accepted := testUDPControl(t, bind)
			cfg := edgeTestConfig(t)
			cfg.QuotaBytes = 8 << 20
			deviceQuota := int64(4 << 20)
			cfg.Devices = []deviceAuth{{UUID: cfg.DeviceUUID, DeviceID: "test-udp-user", QuotaBytes: &deviceQuota}}
			cfg.LANExceptions = []string{"127.0.0.1/32"} // explicit test-only permission
			cfg.Exits = append(cfg.Exits, exitNode{ID: "fixed", Country: "US", Role: "foreign", Priority: 2})
			cfg.Subscriptions = []subContext{{SubscriptionID: "test-udp", Routes: []string{"f", "fixed"}}}
			domain := "echo.invalid"
			if pin == "" {
				cfg.Exits[0].SOCKSAddr = endpoint.SOCKSAddr
				cfg.Policy = &policy.Policy{SchemaVersion: 1, DefaultAction: policy.ActionBlock, Rules: []policy.Rule{
					{ID: "only-udp", Enabled: true, DomainExact: []string{domain}, Proto: policy.ProtoUDP, Action: policy.ActionForeignExit, ExitID: "f"},
				}}
			} else {
				cfg.Exits[1].SOCKSAddr = endpoint.SOCKSAddr
				domain = ""
			}
			// Match loadConfig, which associates identities before newDatapath.
			if err := cfg.normalizeSubscriptionContexts(); err != nil {
				t.Fatal(err)
			}
			dp := newEdgeTestDatapath(t, cfg)
			dp.health["fixed"].RecordSuccess(time.Now())
			dp.resolveExit = func(_ context.Context, e exitNode, host string) ([]netip.Addr, error) {
				if e.ID != "f" || host != "echo.invalid" {
					t.Errorf("unexpected DNS scope %s for %q", e.ID, host)
				}
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			dp.hubTrojan.Store(trojan)
			client, done := udpTestIngressPipe(t, dp, pin)
			port := uint16(echo.LocalAddr().(*net.UDPAddr).Port)
			var target []byte
			if trojan {
				header, dst := trojanUDPRequest(cfg.DeviceUUID, port, domain)
				target = dst
				if _, err := client.Write(header); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := client.Write(vlessUDPTestHeader(cfg.DeviceUUID, port, domain)); err != nil {
					t.Fatal(err)
				}
				var ack [2]byte
				if _, err := io.ReadFull(client, ack[:]); err != nil || ack != [2]byte{} {
					t.Fatalf("VLESS UDP handshake: %x %v", ack, err)
				}
			}
			var up, down uint64
			for _, request := range [][]byte{{1}, bytes.Repeat([]byte{0x42}, 1400), {0, 1, 2}} {
				frame := func(data []byte) []byte {
					pkt := binary.BigEndian.AppendUint16(bytes.Clone(target), uint16(len(data)))
					if trojan {
						pkt = append(pkt, 13, 10)
					}
					return append(pkt, data...)
				}
				if _, err := client.Write(frame(request)); err != nil {
					t.Fatal(err)
				}
				expected := udpTestEcho(t, relay, echo, request)
				want := frame(expected)
				got := make([]byte, len(want))
				if _, err := io.ReadFull(client, got); err != nil || !bytes.Equal(got, want) {
					t.Fatalf("invalid framed UDP reply (%d bytes): %v", len(got), err)
				}
				up += uint64(len(request))
				down += uint64(len(expected))
			}
			_ = client.Close()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("UDP shutdown timeout")
			}
			ctrl := <-accepted
			if ctrl == nil {
				t.Fatal("missing SOCKS control channel")
			}
			defer ctrl.Close()
			if _, err := ctrl.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("SOCKS control still open: %v", err)
			}
			if gotUp, gotDown := dp.uploadBytes.Load(), dp.downloadBytes.Load(); gotUp != up || gotDown != down {
				t.Fatalf("payload counters got %d/%d want %d/%d", gotUp, gotDown, up, down)
			}
			ledger := dp.quotaFor(cfg.Devices[0].DeviceID).(*limits.QuotaLedger)
			tracker, err := ledger.DeviceTracker(cfg.Devices[0].DeviceID, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			for _, st := range []limits.State{ledger.AccountState(time.Now()), tracker.Snapshot(time.Now())} {
				if st.Used != int64(up+down) || st.OpenReservations != 0 {
					t.Fatalf("unexpected payload accounting %+v", st)
				}
			}
		})
	}
}

func TestVLESSUDPRefusalBeforeEgress(t *testing.T) {
	for _, tc := range []struct{ name, pin, domain string }{
		{"loopback", "", ""},
		{"private-answer", "", "private.invalid"},
		{"no-route-grant", "f", ""},
		{"unknown-device", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			cfg := edgeTestConfig(t)
			cfg.Exits[0].SOCKSAddr = ln.Addr().String()
			if tc.pin != "" || tc.name == "unknown-device" {
				cfg.LANExceptions = []string{"127.0.0.1/32"}
			}
			dp := newEdgeTestDatapath(t, cfg)
			dp.resolveExit = func(context.Context, exitNode, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			client, done := udpTestIngressPipe(t, dp, tc.pin)
			id := cfg.DeviceUUID
			if tc.name == "unknown-device" {
				id = "00000000-0000-0000-0000-000000000000"
			}
			go func() { _, _ = client.Write(append(vlessUDPTestHeader(id, 53, tc.domain), 0, 1, 1)) }()
			reply, err := io.ReadAll(client)
			if err != nil || len(reply) > 2 || tc.name == "unknown-device" && len(reply) > 0 {
				t.Fatalf("unexpected response %x %v", reply, err)
			}
			<-done
			_ = ln.SetDeadline(time.Now().Add(40 * time.Millisecond))
			if c, err := ln.Accept(); err == nil {
				_ = c.Close()
				t.Fatal("denied datagram reached exit adapter")
			} else if n, ok := err.(net.Error); !ok || !n.Timeout() {
				t.Fatal(err)
			}
			if dp.uploadBytes.Load() != 0 || dp.downloadBytes.Load() != 0 {
				t.Fatal("denied traffic charged")
			}
		})
	}
}

// A datagram that cannot fit a remaining quota must never leak a prefix
// or be split into several packets to satisfy stream-oriented admission.
func TestVLESSUDPAtomicDenial(t *testing.T) {
	for _, tc := range []string{"account-quota", "device-quota", "zero-rate"} {
		t.Run(tc, func(t *testing.T) {
			cfg := edgeTestConfig(t)
			quota, zero := int64(3), int64(0)
			switch tc {
			case "account-quota":
				cfg.QuotaBytes = quota
			case "device-quota":
				cfg.Devices = []deviceAuth{{UUID: cfg.DeviceUUID, DeviceID: "limited", QuotaBytes: &quota}}
			case "zero-rate":
				cfg.AccountRate = &rateConf{UploadBPS: &zero}
			}
			dp := newEdgeTestDatapath(t, cfg)
			e := enforcer{dp: dp, deviceID: cfg.Devices[0].DeviceID, dir: limits.Upload, packetCtx: context.Background()}
			var out bytes.Buffer
			n, err := e.pass(&out, []byte("must arrive whole"))
			if err == nil || n != 0 || out.Len() != 0 {
				t.Fatalf("denied datagram sent %d bytes: %v", n, err)
			}
			if err := e.closeBatch(time.Now()); err != nil {
				t.Fatal(err)
			}
			if st := dp.quotaFor(e.deviceID).AccountState(time.Now()); st.Used != 0 || st.OpenReservations != 0 {
				t.Fatalf("denial consumed account quota: %+v", st)
			}
		})
	}
}
