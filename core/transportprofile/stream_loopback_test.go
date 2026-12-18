package transportprofile

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Opt-in wire test. No public network, existing profiles or credentials.
// Each pair of real engines receives the exact output from the renderer.
func TestSingBoxStreamLoopback(t *testing.T) { testStreamPairs(t, false) }

// Only the outer peer uses IPv6. TCP and UDP targets remain IPv4 so this
// test fails if the transit address policy is applied to user destinations.
func TestSingBoxIPv6Loopback(t *testing.T) {
	testStreamPairs(t, true)
	testRealityPairs(t, true)
}

func testStreamPairs(t *testing.T, ipv6 bool) {
	bin := os.Getenv("ARA_TEST_SING_BOX_PATH")
	if bin == "" {
		t.Skip("set ARA_TEST_SING_BOX_PATH for the loopback integration")
	}
	v, err := exec.Command(bin, "version").Output()
	if err != nil || !strings.HasPrefix(string(v), "sing-box version 1.14.9\n") {
		t.Fatal("expected pinned sing-box 1.14.9", err)
	}
	crt, key := makeTransitCert(t)
	protocols := []Protocol{ProtocolVLESS, ProtocolTrojan, ProtocolAnyTLS, ProtocolHysteria2}
	for _, proto := range protocols {
		streams := []string{"tcp", "ws", "grpc"}
		if proto == ProtocolHysteria2 {
			streams = []string{"udp"}
		}
		for _, stream := range streams {
			if proto == ProtocolAnyTLS && stream != "tcp" {
				continue
			}
			t.Run(string(proto)+"-"+stream, func(t *testing.T) {
				p := trojanProfile()
				p.TLS.ServerName = "exit.example"
				p.TLS.CAPath = crt
				p.Protocol = proto
				if stream == "udp" {
					p.Transport = TransportUDP
				} else {
					p.Stream = stream
				}
				cred := Credential{Password: uuid.NewString(), UUID: uuid.NewString()}
				ep := loopbackPeer(t, ipv6, p.Transport)
				inbound, err := RenderExitServer(p, ep, cred, crt, key)
				if err != nil {
					t.Fatal(err)
				}
				runTransitEngine(t, bin, inbound, ep.Port)
				port := freeTransitPort(t)
				outbound, err := RenderExitAdapter(p, ep, cred, "127.0.0.1", port)
				if err != nil {
					t.Fatal(err)
				}
				runTransitEngine(t, bin, outbound, port)
				testTransitTCP(t, port)
				testTransitUDP(t, port)
			})
		}
	}
}

func makeTransitCert(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	crt, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"exit.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &signer.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	p, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p}), 0600); err != nil {
		t.Fatal(err)
	}
	return crt, key
}

func freeTransitPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func loopbackPeer(t *testing.T, ipv6 bool, network Transport) Endpoint {
	t.Helper()
	if !ipv6 {
		if network == TransportUDP {
			l, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			return Endpoint{Host: "127.0.0.1", Port: l.LocalAddr().(*net.UDPAddr).Port}
		}
		return Endpoint{Host: "127.0.0.1", Port: freeTransitPort(t)}
	}
	var addr string
	if network == TransportUDP {
		l, err := net.ListenPacket("udp6", "[::1]:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		addr = l.LocalAddr().String()
	} else {
		l, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		addr = l.Addr().String()
	}
	ep, err := ParseIPv6Endpoint(addr)
	if err != nil {
		t.Fatal(err)
	}
	return ep
}

func runTransitEngine(t *testing.T, bin string, cfg map[string]any, port int) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "example.json")
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	if err = exec.Command(bin, "check", "-c", path).Run(); err != nil {
		t.Fatal("sing-box check", err)
	}
	cmd := exec.Command(bin, "run", "-c", path)
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	in := cfg["inbounds"].([]map[string]any)[0]
	host := in["listen"].(string)
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	network := "tcp4"
	if host == "::1" {
		network = "tcp6"
	}
	for until := time.Now().Add(4 * time.Second); time.Now().Before(until); {
		if in["type"] == "hysteria2" {
			l, err := net.ListenPacket("udp", addr)
			if errors.Is(err, syscall.EADDRINUSE) {
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			l.Close()
			time.Sleep(20 * time.Millisecond)
			continue
		}
		c, err := net.DialTimeout(network, addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("listener did not start")
}

func transitSOCKS(t *testing.T, proxy int, command byte, port int) (net.Conn, int) {
	t.Helper()
	c, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(proxy), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err = c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err = io.ReadFull(c, reply[:2]); err != nil || reply[0] != 5 || reply[1] != 0 {
		t.Fatal("SOCKS negotiation", err)
	}
	if _, err = c.Write([]byte{5, command, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}); err != nil {
		t.Fatal(err)
	}
	// A SOCKS5 CONNECT reply can describe the outbound IPv6 bind
	// address even when the local SOCKS client uses IPv4. Consume the
	// whole frame before reading any echoed payload.
	if _, err = io.ReadFull(c, reply[:4]); err != nil || reply[0] != 5 || reply[1] != 0 || reply[2] != 0 {
		t.Fatal("SOCKS reply", reply[:4], err)
	}
	var size int
	switch reply[3] {
	case 1:
		size = net.IPv4len
	case 4:
		size = net.IPv6len
	case 3:
		if _, err = io.ReadFull(c, reply[:1]); err != nil || reply[0] == 0 {
			t.Fatal("SOCKS bound host", err)
		}
		size = int(reply[0])
	default:
		t.Fatal("SOCKS address type", reply[3])
	}
	bound := make([]byte, size+2)
	if _, err = io.ReadFull(c, bound); err != nil {
		t.Fatal("SOCKS bound address", err)
	}
	return c, int(binary.BigEndian.Uint16(bound[size:]))
}

func testTransitTCP(t *testing.T, proxy int) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	data := []byte(uuid.NewString())
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		b := make([]byte, len(data))
		if _, err = io.ReadFull(c, b); err == nil {
			c.Write(b)
		}
	}()
	c, _ := transitSOCKS(t, proxy, 1, l.Addr().(*net.TCPAddr).Port)
	defer c.Close()
	if _, err = c.Write(data); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, len(data))
	if _, err = io.ReadFull(c, b); err != nil || !bytes.Equal(b, data) {
		t.Fatal("TCP echo", err)
	}
}

func testTransitUDP(t *testing.T, proxy int) {
	t.Helper()
	target, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	client, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctrl, relayPort := transitSOCKS(t, proxy, 3, client.LocalAddr().(*net.UDPAddr).Port)
	defer ctrl.Close()
	relay := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: relayPort}
	port := target.LocalAddr().(*net.UDPAddr).Port
	frame := []byte{0, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}
	for i := 0; i < 2; i++ {
		client.SetDeadline(time.Now().Add(4 * time.Second))
		target.SetDeadline(time.Now().Add(4 * time.Second))
		msg := []byte(uuid.NewString())
		wire := append(frame, msg...)
		if _, err = client.WriteTo(wire, relay); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 128)
		n, addr, err := target.ReadFrom(b)
		if err != nil || !bytes.Equal(b[:n], msg) {
			t.Fatal("UDP target", err)
		}
		if _, err = target.WriteTo(b[:n], addr); err != nil {
			t.Fatal(err)
		}
		n, _, err = client.ReadFrom(b)
		if err != nil || !bytes.Equal(b[:n], wire) {
			t.Fatal("UDP response", err)
		}
	}
}

// For REALITY the TLS target is our own fixture on a second loopback port.
func TestSingBoxRealityLoopback(t *testing.T) { testRealityPairs(t, false) }

func testRealityPairs(t *testing.T, ipv6 bool) {
	bin := os.Getenv("ARA_TEST_SING_BOX_PATH")
	if bin == "" {
		t.Skip("set ARA_TEST_SING_BOX_PATH for the loopback integration")
	}
	v, err := exec.Command(bin, "version").Output()
	if err != nil || !strings.HasPrefix(string(v), "sing-box version 1.14.9\n") {
		t.Fatal("expected pinned sing-box 1.14.9", err)
	}
	crt, key := makeTransitCert(t)
	pair, err := tls.LoadX509KeyPair(crt, key)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	if ipv6 {
		server.Listener.Close()
		server.Listener, err = net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Fatal(err)
		}
	}
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
	server.EnableHTTP2 = true
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	for _, flow := range []string{"", FlowVision} {
		t.Run("reality-"+flow, func(t *testing.T) {
			p := trojanProfile()
			p.Protocol = ProtocolVLESS
			p.Security = SecurityREALITY
			private, public, sid, err := NewRealityIdentity()
			if err != nil {
				t.Fatal(err)
			}
			p.TLS = &TLS{ServerName: "exit.example", Flow: flow, RealityPublicKey: public, RealityShortID: sid, RealityHandshakePort: server.Listener.Addr().(*net.TCPAddr).Port}
			cred := Credential{UUID: uuid.NewString(), RealityPrivateKey: private}
			ep := loopbackPeer(t, ipv6, p.Transport)
			inbound, err := RenderExitServer(p, ep, cred, "", "")
			if err != nil {
				t.Fatal(err)
			}
			runTransitEngine(t, bin, inbound, ep.Port)
			port := freeTransitPort(t)
			outbound, err := RenderExitAdapter(p, ep, cred, "127.0.0.1", port)
			if err != nil {
				t.Fatal(err)
			}
			runTransitEngine(t, bin, outbound, port)
			testTransitTCP(t, port)
			testTransitUDP(t, port)
		})
	}
}
