package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
)

// Trojan UDP embeds a SOCKS address, a length and CRLF on each packet.
// ARA authenticates and authorizes one destination per association.
// A new destination needs a new, independently authorized connection.
type trojanPackets struct {
	net.Conn
	target []byte
}

var errTrojanPacket = errors.New("invalid or changed Trojan UDP target or frame")

// socksReadAddr has already checked the address type, size and port.
func trojanTarget(atyp byte, host string, port int) []byte {
	dst := []byte{atyp}
	switch atyp {
	case 1:
		dst = append(dst, net.ParseIP(host).To4()...)
	case 3:
		dst = append(dst, byte(len(host)))
		dst = append(dst, host...)
	case 4:
		dst = append(dst, net.ParseIP(host).To16()...)
	}
	return binary.BigEndian.AppendUint16(dst, uint16(port))
}

func (s *trojanPackets) Read(p []byte) (int, error) {
	var header [1 + 1 + 255 + 2 + 4]byte
	n := len(s.target)
	if _, err := io.ReadFull(s.Conn, header[:n+4]); err != nil {
		return 0, err
	}
	if !bytes.Equal(header[:n], s.target) || header[n+2] != '\r' || header[n+3] != '\n' {
		return 0, errTrojanPacket
	}
	size := int(binary.BigEndian.Uint16(header[n:]))
	if size == 0 || size > packetMax || size > len(p) {
		return 0, errTrojanPacket
	}
	return io.ReadFull(s.Conn, p[:size])
}

func (s *trojanPackets) Write(p []byte) (int, error) {
	if len(p) == 0 || len(p) > packetMax {
		return 0, errTrojanPacket
	}
	var header [1 + 1 + 255 + 2 + 4]byte
	n := copy(header[:], s.target)
	binary.BigEndian.PutUint16(header[n:], uint16(len(p)))
	header[n+2], header[n+3] = '\r', '\n'
	if _, err := writeAll(s.Conn, header[:n+4]); err != nil {
		return 0, err
	}
	return writeAll(s.Conn, p)
}
