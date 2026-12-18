package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"aravpn/internal/transport"
	"golang.org/x/net/websocket"
)

func testWSClient(t *testing.T, c net.Conn) *websocket.Conn {
	t.Helper()
	cfg, err := websocket.NewConfig("wss://edge.invalid:65530"+transport.WebSocketPath, "https://edge.invalid:65530")
	if err != nil {
		t.Fatal(err)
	}
	ws, err := websocket.NewClient(cfg, c)
	if err != nil {
		t.Fatal(err)
	}
	ws.PayloadType = websocket.BinaryFrame
	return ws
}

func TestWebSocketAndRawAccess(t *testing.T) {
	for _, mode := range []string{"vless", "trojan", "websocket", "websocket-fixed"} {
		t.Run(mode, func(t *testing.T) {
			cfg := edgeTestConfig(t)
			cfg.TrojanIngress = true
			cfg.Devices = []deviceAuth{{UUID: cfg.DeviceUUID, DeviceID: "test-ws-user"}}
			cfg.Subscriptions = []subContext{{SubscriptionID: "test", Routes: []string{"f"}}}
			cfg.LANExceptions = []string{"192.0.2.1/32"}
			addr, seen := fakeEgress(t)
			cfg.Exits[0].SOCKSAddr = addr
			// Match loadConfig, which associates identities before newDatapath.
			if err := cfg.normalizeSubscriptionContexts(); err != nil {
				t.Fatal(err)
			}
			dp := newEdgeTestDatapath(t, cfg)
			raw, server := net.Pipe()
			defer raw.Close()
			_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
			pin := ""
			if mode == "websocket-fixed" {
				pin = "f"
			}
			done := make(chan struct{})
			go func() { defer close(done); dp.handleAccess(server, pin) }()
			peer := raw
			uuid := uuidBytes(cfg.DeviceUUID)
			h := append([]byte{0}, uuid[:]...)
			h = append(h, 0, 1, 1, 187, 1, 192, 0, 2, 1)
			if mode == "trojan" {
				digest := sha256.Sum224([]byte(transport.TrojanPassword(cfg.DeviceUUID)))
				h = append([]byte(hex.EncodeToString(digest[:])), 13, 10, 1, 1, 192, 0, 2, 1, 1, 187, 13, 10)
			}
			if strings.HasPrefix(mode, "websocket") {
				peer = testWSClient(t, raw)
				// The VLESS header may span multiple independent binary frames.
				if _, err := peer.Write(h[:7]); err != nil {
					t.Fatal(err)
				}
				h = h[7:]
			}
			if _, err := peer.Write(h); err != nil {
				t.Fatal(err)
			}
			if ws, ok := peer.(*websocket.Conn); ok {
				var accept []byte
				if err := binaryWS.Receive(ws, &accept); err != nil || !bytes.Equal(accept, []byte{0, 0}) {
					t.Fatalf("missing binary VLESS accept frame: %v", err)
				}
			}
			body := edgeReadUntil(t, peer, "CANARY", 3*time.Second)
			if !bytes.Contains(body, []byte("CANARY")) {
				t.Fatal("missing upstream reply")
			}
			if target := <-seen; target != "192.0.2.1:443" {
				t.Fatal(target)
			}
			_ = raw.Close()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("access did not shut down")
			}
		})
	}
}

func TestWebSocketRejectUpgrade(t *testing.T) {
	const good = "GET /ara/ws HTTP/1.1\r\nHost: edge.invalid\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
	for name, invalid := range map[string]string{
		"path":        strings.Replace(good, "/ara/ws", "/ara/ws2", 1),
		"query":       strings.Replace(good, "/ara/ws", "/ara/ws?ed=1", 1),
		"token":       strings.Replace(good, "Connection: Upgrade", "Connection: NotUpgrade", 1),
		"body":        good + "Content-Length: 42\r\n",
		"chunked":     good + "Transfer-Encoding: chunked\r\n",
		"subprotocol": good + "Sec-WebSocket-Protocol: dummy\r\n",
		"size":        good + "X-Fill: " + strings.Repeat("x", maxUpgradeHeader) + "\r\n",
		"key":         strings.Replace(good, "dGhlIHNhbXBsZSBub25jZQ==", "a", 1),
	} {
		t.Run(name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(2 * time.Second))
			go serveVLESSWebSocket(server, func(net.Conn) { t.Error("accepted invalid WS upgrade") })
			go func() { _, _ = io.WriteString(client, invalid+"\r\n") }()
			data, err := io.ReadAll(client)
			if err != nil || bytes.Contains(data, []byte("101 Switching")) {
				t.Fatalf("expected prompt refusal, got %q %v", data, err)
			}
		})
	}
}

func TestWebSocketIngressTrustBoundary(t *testing.T) {
	for _, tc := range []string{"text", "oversize"} {
		t.Run(tc, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(3 * time.Second))
			_ = server.SetDeadline(time.Now().Add(3 * time.Second))
			done := make(chan struct{})
			go func() {
				defer close(done)
				serveVLESSWebSocket(server, func(c net.Conn) {
					if c.LocalAddr() != server.LocalAddr() || c.RemoteAddr() != server.RemoteAddr() {
						t.Error("WS changed socket identity")
					}
					if n, err := c.Read(make([]byte, 16)); err == nil || n != 0 {
						t.Errorf("accepted invalid binary frame: %d bytes", n)
					}
				})
			}()
			ws := testWSClient(t, client)
			if tc == "text" {
				ws.PayloadType = websocket.TextFrame
				_, _ = ws.Write([]byte("not binary"))
			} else {
				// Masked binary, advertised payload 1 MiB. The reader must reject
				// this frame immediately without waiting for the advertised bytes.
				_, _ = client.Write([]byte{0x82, 0xff, 0, 0, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0})
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("invalid frame stalled the listener")
			}
		})
	}
}
