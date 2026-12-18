package main

import (
	"bufio"
	"encoding/base64"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"aravpn/internal/transport"
	"golang.org/x/net/websocket"
)

const (
	maxUpgradeHeader = 8 << 10
	maxBinaryFrame   = 256 << 10
)

// The accepted connection already belongs to Edge. Feed a single bounded
// request to net/http, never create a second listener or a keepalive loop.
// handleAccess has already set a deadline that includes the HTTP upgrade.
func serveVLESSWebSocket(conn net.Conn, serve func(net.Conn)) {
	defer conn.Close()
	limited := &io.LimitedReader{R: conn, N: maxUpgradeHeader}
	reader := bufio.NewReader(limited)
	req, err := http.ReadRequest(reader)
	if err != nil || !validWebSocketUpgrade(req) || reader.Buffered() != 0 {
		return
	}
	// No request body or pipelined early data. The same reader can now
	// transport the upgraded connection until EOF.
	limited.N = math.MaxInt64
	server := websocket.Server{
		Handler: func(ws *websocket.Conn) {
			ws.PayloadType = websocket.BinaryFrame
			ws.MaxPayloadBytes = maxBinaryFrame
			// Keep the accepted socket's addresses. websocket.Conn.LocalAddr
			// comes from the client-supplied Host header and would allow a
			// different listener's quota/rate policy to be selected.
			serve(&wsIngress{Conn: conn, ws: ws})
		},
	}
	server.ServeHTTP(wsHandoff{Conn: conn, reader: reader}, req)
}

func validWebSocketUpgrade(req *http.Request) bool {
	if req.Method != http.MethodGet || req.RequestURI != transport.WebSocketPath || req.Host == "" ||
		req.Proto != "HTTP/1.1" || req.ContentLength != 0 || len(req.TransferEncoding) > 0 ||
		req.Header.Values("Sec-WebSocket-Protocol") != nil || req.Header.Values("Sec-WebSocket-Extensions") != nil ||
		len(req.Header.Values("Sec-WebSocket-Key")) != 1 || !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") ||
		req.Header.Get("Sec-WebSocket-Version") != "13" {
		return false
	}
	key, err := base64.StdEncoding.Strict().DecodeString(req.Header.Get("Sec-WebSocket-Key"))
	if err != nil || len(key) != 16 {
		return false
	}
	for _, token := range strings.Split(req.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
			return true
		}
	}
	return false
}

// x/net/websocket takes over via http.Hijacker from its first instruction.
// No http.Server owns this already accepted and pre-read TLS connection.
type wsHandoff struct {
	net.Conn
	reader *bufio.Reader
}

func (w wsHandoff) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.Conn, bufio.NewReadWriter(w.reader, bufio.NewWriter(w.Conn)), nil
}
func (w wsHandoff) Header() http.Header { return make(http.Header) }
func (w wsHandoff) WriteHeader(status int) {
	_ = (&http.Response{StatusCode: status, ProtoMajor: 1, ProtoMinor: 1, Close: true}).Write(w.Conn)
}

type wsIngress struct {
	net.Conn
	ws      *websocket.Conn
	mu      sync.Mutex
	pending []byte
}

var binaryWS = websocket.Codec{
	Unmarshal: func(data []byte, kind byte, v any) error {
		if kind != websocket.BinaryFrame {
			return websocket.ErrNotSupported
		}
		*v.(*[]byte) = data
		return nil
	},
}

// Map binary frames to a byte stream. The codec enforces MaxPayloadBytes,
// unlike websocket.Conn.Read, which also accepts text.
func (c *wsIngress) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.pending) == 0 {
		if err := binaryWS.Receive(c.ws, &c.pending); err != nil {
			return 0, err
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	if len(c.pending) == 0 {
		c.pending = nil
	}
	return n, nil
}

func (c *wsIngress) Write(b []byte) (int, error) {
	n, err := c.ws.Write(b)
	if err != nil {
		return 0, err
	}
	return n, nil
}

// WebSockets lack TCP half-close. Bound the final close frame when the
// upstream finishes. Hard errors and revocations close the raw socket
// via net.Conn.Close so a stalled peer cannot hold up another writer.
func (c *wsIngress) CloseWrite() error {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	return c.ws.Close()
}
