package exitsite

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIsolatedDocument(t *testing.T) {
	c := Config{Listen: "192.0.2.10:8443", ServerName: "exit.example", CertFile: "/private/cert", KeyFile: "/private/key"}
	if err := c.Serve(context.Background()); !errors.Is(err, ErrDisabled) {
		t.Fatal("must opt in")
	}
	h := c.handler()
	for _, tc := range []struct {
		method, path, host, lang string
		code                     int
		contains                 string
	}{
		{"GET", "/", "exit.example:8443", "ru-RU", 200, "Скоро вернёмся"},
		{"GET", "/", "exit.example", "en-US", 200, "We’ll be back soon"},
		{"GET", "/?lang=ru", "exit.example", "en-US", 200, "Скоро вернёмся"},
		{"HEAD", "/", "exit.example", "en", 200, ""},
		{"POST", "/", "exit.example", "", 405, ""},
		{"GET", "/api/v1/status", "exit.example", "", 404, ""},
		{"GET", "/site.json", "exit.example", "", 404, ""},
		{"GET", "/", "other.example", "", 404, ""},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.Host = tc.host
		r.Header.Set("Accept-Language", tc.lang)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		b := w.Body.String()
		if w.Code != tc.code || !strings.Contains(b, tc.contains) || (tc.contains == "" && b != "") {
			t.Errorf("unexpected response %s %s [%d]", tc.method, tc.path, w.Code)
		}
		if strings.Contains(b, "/private/") || strings.Contains(b, "<script") || w.Header().Get("Set-Cookie") != "" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
			t.Fatal("unsafe public response")
		}
	}
	c.Title = "</title><script>alert()</script>"
	c.Text = "<img src=x>"
	b := string(c.Preview("ru"))
	if strings.Contains(b, "<script") || strings.Contains(b, "<img") || !strings.Contains(b, "&lt;img") {
		t.Fatal("public text must be escaped")
	}
}

func TestSiteConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "site.json")
	base := `{"listen":"192.0.2.10:8443","server_name":"exit.example"}`
	for _, bad := range []string{"0.0.0.0:443", "[::]:443", "192.0.2.10:0", "localhost:443", ":443", "224.0.0.1:443"} {
		if (Config{Listen: bad, ServerName: "exit.example"}).valid() {
			t.Error("accepted", bad)
		}
	}
	for _, raw := range []string{base + "{}", strings.Replace(base, "}", `,"token":"extra"}`, 1), strings.Repeat(" ", 16385) + base, strings.Replace(base, "exit.example", "a/../b", 1)} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Error("invalid config")
		}
	}
	if err := os.WriteFile(path, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	if c, err := Load(path); err != nil || c.Enabled {
		t.Fatal("not disabled by default")
	}
}

func TestSiteCertificate(t *testing.T) {
	dir := t.TempDir()
	c := Config{ServerName: "exit.example", CertFile: filepath.Join(dir, "cert.pem"), KeyFile: filepath.Join(dir, "key.pem")}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(c.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		expires time.Duration
		ok      bool
	}{{"exit.example", time.Hour, true}, {"other.example", time.Hour, false}, {"exit.example", -time.Minute, false}} {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{test.name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(test.expires)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(c.CertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err = c.Certificate(); (err == nil) != test.ok {
			t.Fatal("incorrect SAN/expiry handling")
		}
	}
}
