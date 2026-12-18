package service

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"aravpn/core/fedauth"
)

func TestFederationAddressValidation(t *testing.T) {
	t.Setenv("ARA_FEDERATION_IPV6_ONLY", "")
	for _, base := range []string{"https://panel.example:29445", "https://[2001:db8::40]:29445", "https://[::1]", "http://[::1]:8080", "http://localhost:8080", "http://127.0.0.1:8080", "https://192.0.2.1"} {
		if err := ValidateFedBase(base); err != nil {
			t.Errorf("%s: %v", base, err)
		}
	}
	if c := NewFedCall("https://192.0.2.1", nil); c.HTTP.Transport != nil {
		t.Fatal("default transport changed")
	}
	for _, base := range []string{"", "https://:443", "https://[::1]:", "https://[::1]:65536", "https://[::1]:-1", "https://[::1]:0", "https://host:abc", "https://host:0", "https://host:65536", "https://host:", "https://[]", "https://[host]", "https://[192.0.2.1]", "https://2001:db8::1", "https://[fe80::1%25eth0]", "https://[::1", "http://[2001:db8::1]", "https://user:pass@panel.example", "https://panel.example?q=x", "https://panel.example#frag"} {
		if err := ValidateFedBase(base); err == nil {
			t.Errorf("accepted malformed federation URL %s", base)
		}
	}
}

func TestFederationIPv6Only(t *testing.T) {
	t.Setenv("ARA_FEDERATION_IPV6_ONLY", "1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	if !FederationIPv6Only() {
		t.Fatal("mode disabled")
	}
	for _, base := range []string{"https://[2001:db8::1]:8443", "https://panel.example:443", "http://[::1]:8080"} {
		call := NewFedCall(base, nil)
		tr, ok := call.HTTP.Transport.(*http.Transport)
		if !ok || tr.Proxy != nil || tr.DialContext == nil || tr.DialTLSContext != nil || tr.TLSClientConfig != nil {
			t.Errorf("unprotected federation transport %q", base)
		}
		if call.HTTP.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
			t.Fatal("redirect allowed")
		}
	}
	for _, base := range []string{"https://192.0.2.1", "https://[::ffff:192.0.2.1]:443", "http://127.0.0.1:8080"} {
		if err := ValidateFedBase(base); err == nil {
			t.Errorf("IPv4 endpoint accepted %s", base)
		}
		c := NewFedCall(base, nil)
		if _, ok := c.HTTP.Transport.(fedBaseError); !ok {
			t.Fatal("raw event client can bypass rejected origin")
		}
		if _, err := c.PostRedeem("fixture", "panel-a", "test"); err == nil {
			t.Fatal("IPv4 redeem allowed")
		}
	}
}

// Linux integration requires only ::1. No external lookup, public CA,
// administrator credentials or non-loopback listener is involved.
func TestFederationIPv6LoopbackTLS(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux IPv6 loopback suite")
	}
	t.Setenv("ARA_FEDERATION_IPV6_ONLY", "1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")
	ident, err := fedauth.LoadOrCreate(t.TempDir(), "panel-a")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatalf("IPv6 loopback required: %v", err)
	}
	var served atomic.Int32
	const domain = "panel.example.com"
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remote, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || remote.Addr() != netip.IPv6Loopback() || r.TLS == nil {
			t.Error("wrong peer family or protocol")
		}
		if strings.HasPrefix(r.Host, domain) && r.TLS.ServerName != domain {
			t.Errorf("lost SNI: %q", r.TLS.ServerName)
		}
		switch r.URL.Path {
		case "/api/fed/v1/topology/import":
			ts, _ := strconv.ParseInt(r.Header.Get("X-ARA-Timestamp"), 10, 64)
			b, _ := io.ReadAll(r.Body)
			if err := fedauth.Verify(ident.PublicHex(), r.Method, r.URL.Path, ts, r.Header.Get("X-ARA-Nonce"), r.Header.Get("X-ARA-Signature"), b, time.Now()); err != nil {
				t.Error(err)
			}
		case "/api/fed/v1/link/redeem", "/api/fed/v1/node-events":
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		served.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: h, ReadHeaderTimeout: 2 * time.Second}}
	srv.StartTLS()
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	call := NewFedCall(srv.URL, ident)
	tr := call.HTTP.Transport.(*http.Transport)
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	defer call.HTTP.CloseIdleConnections()
	if _, err := call.PostRedeem("fixture", ident.PanelID, ident.PublicHex()); err != nil {
		t.Fatal(err)
	}
	if _, err := call.Do("POST", "/api/fed/v1/topology/import", map[string]string{"action": "test"}); err != nil {
		t.Fatal(err)
	}
	// Replace DNS only. The original tcp6 dialer and certificate check still run.
	named := NewFedCall("https://"+domain, ident)
	namedTr := named.HTTP.Transport.(*http.Transport)
	namedTr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	dial := namedTr.DialContext
	namedTr.DialContext = func(ctx context.Context, n, addr string) (net.Conn, error) {
		if addr != domain+":443" {
			t.Errorf("changed DNS host: %q", addr)
		}
		return dial(ctx, n, ln.Addr().String())
	}
	defer named.HTTP.CloseIdleConnections()
	resp, err := named.HTTP.Post(named.Base+"/api/fed/v1/node-events", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if served.Load() != 3 {
		t.Fatal("missing federation calls")
	}
	// An available IPv4 listener must still be rejected by the low-level dialer.
	v4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer v4.Close()
	if c, err := tr.DialContext(context.Background(), "tcp", v4.Addr().String()); err == nil {
		c.Close()
		t.Fatal("IPv4 fallback bypassed the origin check")
	}
}
