package accesshub

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"aravpn/internal/transport"
	"github.com/google/uuid"
)

// Optional integration with pinned engines. The only possible destination
// is a local TLS test peer which checks the listener, UUID and native VLESS
// command, then echoes one request. No system configuration or external I/O.
func TestGatewaySingBoxLoopback(t *testing.T) {
	bin := os.Getenv("ARA_TEST_SING_BOX_PATH")
	if bin == "" {
		t.Skip("set ARA_TEST_SING_BOX_PATH for the isolated integration")
	}
	version, err := exec.Command(bin, "version").Output()
	if err != nil || !bytes.HasPrefix(version, []byte("sing-box version 1.14.9\n")) {
		t.Fatal("expected pinned sing-box 1.14.9")
	}
	cfg, pub := gatewayTestConfig(t)
	pair := testTLS(t, &cfg)
	primary := &cfg.Listeners[0]
	expected := uuid.MustParse(primary.UUIDs[1])
	primary.Port = echoEdge(t, pair, expected)
	for i := range cfg.Listeners {
		ln := &cfg.Listeners[i]
		ln.RealityPort = freeGatewayPort(t)
		ln.AnyTLSPort = freeGatewayPort(t)
		if i > 0 {
			ln.Port = freeGatewayPort(t)
		}
	}
	engine, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	startGateway(t, bin, engine, primary.AnyTLSPort)

	for _, proto := range []string{"hysteria2", "anytls", "vless"} {
		t.Run(proto, func(t *testing.T) {
			port := freeGatewayPort(t)
			trust := object{"server_name": cfg.ServerName, "enabled": true}
			out := object{"type": proto, "server": "127.0.0.1", "tls": trust}
			switch proto {
			case "hysteria2":
				trust["certificate_path"] = cfg.CAPath
				out["server_port"], out["password"] = primary.Port, HysteriaPassword(expected.String())
			case "anytls":
				trust["certificate_path"] = cfg.CAPath
				out["server_port"], out["password"] = primary.AnyTLSPort, AnyTLSPassword(expected.String())
			case "vless":
				out["server_port"], out["uuid"], out["packet_encoding"] = primary.RealityPort, expected.String(), ""
				trust["utls"] = object{"enabled": true, "fingerprint": "chrome"}
				trust["reality"] = object{"enabled": true, "public_key": pub, "short_id": cfg.ShortID}
			}
			in := object{"type": "direct", "listen": "127.0.0.1", "listen_port": port, "override_address": "127.0.0.1", "override_port": primary.Port}
			client, err := json.Marshal(object{"inbounds": []object{in}, "outbounds": []object{out}})
			if err != nil {
				t.Fatal(err)
			}
			startGateway(t, bin, client, port)
			for _, network := range []string{"tcp4", "udp4"} {
				t.Run(network, func(t *testing.T) {
					c, err := net.DialTimeout(network, "127.0.0.1:"+strconv.Itoa(port), time.Second)
					if err != nil {
						t.Fatal(err)
					}
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(4 * time.Second))
					if _, err = c.Write([]byte("ping")); err != nil {
						t.Fatal(err)
					}
					var reply [5]byte
					cmd := byte(1)
					if network == "udp4" {
						cmd = 2
					}
					if _, err = io.ReadFull(c, reply[:]); err != nil || reply != [5]byte{cmd, 'p', 'o', 'n', 'g'} {
						t.Fatalf("missing authenticated Edge echo: %v", err)
					}
				})
			}
		})
	}
}

func testTLS(t *testing.T, c *Config) tls.Certificate {
	t.Helper()
	dir := t.TempDir()
	c.CertPath = filepath.Join(dir, "cert.pem")
	c.KeyPath = filepath.Join(dir, "key.pem")
	c.CAPath = c.CertPath
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{c.ServerName}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(c.CertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(c.KeyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}), 0600); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(c.CertPath, c.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func echoEdge(t *testing.T, pair tls.Certificate, expected uuid.UUID) int {
	t.Helper()
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(4 * time.Second))
				id, cmd, host, dst, err := transport.ParseRequest(c)
				if err != nil || id != expected || host != "127.0.0.1" || dst != port || (cmd != 1 && cmd != 2) {
					return
				}
				if transport.WriteAccept(c) != nil {
					return
				}
				if cmd == 2 {
					var n [2]byte
					if _, err := io.ReadFull(c, n[:]); err != nil || n != [2]byte{0, 4} {
						return
					}
				}
				var payload [4]byte
				if _, err := io.ReadFull(c, payload[:]); err != nil || string(payload[:]) != "ping" {
					return
				}
				data := []byte{cmd, 'p', 'o', 'n', 'g'}
				if cmd == 2 {
					data = append([]byte{0, 5}, data...)
				}
				_, _ = c.Write(data)
			}(conn)
		}
	}()
	return port
}

func freeGatewayPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func startGateway(t *testing.T, bin string, data []byte, port int) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "runtime.json")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command(bin, "check", "-c", file).Run(); err != nil {
		t.Fatal("sing-box check:", err)
	}
	cmd := exec.Command(bin, "run", "-c", file)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	addr := "127.0.0.1:" + strconv.Itoa(port)
	for until := time.Now().Add(3 * time.Second); time.Now().Before(until); {
		c, err := net.DialTimeout("tcp4", addr, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("gateway did not start")
}
