package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net"
	"testing"

	"aravpn/internal/transport"
)

func trojanUDPRequest(id string, port uint16, domain string) ([]byte, []byte) {
	key := sha256.Sum224([]byte(transport.TrojanPassword(id)))
	header := append([]byte(hex.EncodeToString(key[:])), 13, 10, 3)
	dst := []byte{1, 127, 0, 0, 1}
	if domain != "" {
		dst = append([]byte{3, byte(len(domain))}, domain...)
	}
	dst = binary.BigEndian.AppendUint16(dst, port)
	return append(append(header, dst...), 13, 10), dst
}

// Memory-only framed stream, no listener or external resolver.
type trojanMemoryConn struct {
	net.Conn
	buf bytes.Buffer
}

func (c *trojanMemoryConn) Read(p []byte) (int, error)  { return c.buf.Read(p) }
func (c *trojanMemoryConn) Write(p []byte) (int, error) { return c.buf.Write(p) }

func TestTrojanUDPFraming(t *testing.T) {
	for _, tc := range []struct {
		host string
		wire []byte
	}{
		{"192.0.2.1", []byte{1, 192, 0, 2, 1, 1, 187}},
		{"a.example", append(append([]byte{3, 9}, "a.example"...), 1, 187)},
		{"2001:db8::1", []byte{4, 0x20, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 187}},
	} {
		c := &trojanMemoryConn{}
		stream := trojanPackets{Conn: c, target: trojanTarget(tc.wire[0], tc.host, 443)}
		payload := []byte{1, 2, 3}
		if n, err := stream.Write(payload); err != nil || n != 3 {
			t.Fatal(n, err)
		}
		frame := append(bytes.Clone(tc.wire), 0, 3, 13, 10, 1, 2, 3)
		if !bytes.Equal(c.buf.Bytes(), frame) {
			t.Fatal("wrong wire framing", tc.host)
		}
		buf := make([]byte, 16)
		if n, err := stream.Read(buf); err != nil || !bytes.Equal(buf[:n], payload) {
			t.Fatal(n, err)
		}
		for _, offset := range []int{0, 2, len(tc.wire) - 1, len(tc.wire), len(tc.wire) + 2, len(tc.wire) + 3} {
			bad := bytes.Clone(frame)
			bad[offset] ^= 1
			c.buf.Reset()
			c.buf.Write(bad)
			if n, err := stream.Read(buf); err == nil || n > 0 {
				t.Fatal("accepted changed target/length/CRLF", offset)
			}
		}
		for _, n := range []int{0, packetMax + 1} {
			if _, err := stream.Write(make([]byte, n)); err == nil {
				t.Fatal("invalid size", n)
			}
		}
	}
}
