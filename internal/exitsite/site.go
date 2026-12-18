// Package exitsite serves exactly one public document. It has no access to
// control state, the panel mux, a file server or any proxy handler.
package exitsite

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type Config struct {
	Enabled    bool   `json:"enabled"`
	Listen     string `json:"listen"`
	ServerName string `json:"server_name"`
	CertFile   string `json:"cert_file"`
	KeyFile    string `json:"key_file"`
	Title      string `json:"title"`
	Text       string `json:"text"`
	TitleEN    string `json:"title_en"`
	TextEN     string `json:"text_en"`
}

var (
	ErrConfig   = errors.New("INVALID_SITE_CONFIG")
	ErrCert     = errors.New("INVALID_SITE_TLS")
	ErrDisabled = errors.New("SITE_DISABLED")
	dnsLabel    = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
)

func Load(path string) (Config, error) {
	var c Config
	f, err := os.Open(path)
	if err != nil {
		return c, ErrConfig
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || len(b) > 16384 || !utf8.Valid(b) {
		return c, ErrConfig
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF || !c.valid() {
		return Config{}, ErrConfig
	}
	return c, nil
}

func (c Config) valid() bool {
	ep, err := netip.ParseAddrPort(c.Listen)
	ip := ep.Addr().Unmap()
	if err != nil || ep.Port() == 0 || ip.Zone() != "" || (!ip.IsGlobalUnicast() && !ip.IsLoopback()) || ep.String() != c.Listen {
		return false
	}
	if len(c.ServerName) > 253 || net.ParseIP(c.ServerName) != nil {
		return false
	}
	for _, part := range strings.Split(c.ServerName, ".") {
		if !dnsLabel.MatchString(part) {
			return false
		}
	}
	return utf8.RuneCountInString(c.Title) <= 120 && utf8.RuneCountInString(c.TitleEN) <= 120 && utf8.RuneCountInString(c.Text) <= 2000 && utf8.RuneCountInString(c.TextEN) <= 2000
}

// Check the actual key pair and SAN at startup. Public trust is checked
// independently by clients, so isolated private CAs also work.
func (c Config) Certificate() (*tls.Certificate, error) {
	if !filepath.IsAbs(c.CertFile) || !filepath.IsAbs(c.KeyFile) {
		return nil, ErrCert
	}
	pair, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, ErrCert
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	now := time.Now()
	if err != nil || leaf.VerifyHostname(c.ServerName) != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, ErrCert
	}
	pair.Leaf = leaf
	return &pair, nil
}

//go:embed index.html
var page string
var layout = template.Must(template.New("site").Parse(page))

func (c Config) Preview(lang string) []byte {
	data := struct{ Lang, Label, Title, Text string }{"ru", "Технические работы", c.Title, c.Text}
	if lang == "en" {
		data.Lang, data.Label = "en", "Scheduled maintenance"
		if c.TitleEN != "" {
			data.Title = c.TitleEN
		}
		if c.TextEN != "" {
			data.Text = c.TextEN
		}
		if data.Title == "" {
			data.Title = "We’ll be back soon"
		}
		if data.Text == "" {
			data.Text = "We’re updating this site. Please try again later."
		}
	} else {
		if data.Title == "" {
			data.Title = "Скоро вернёмся"
		}
		if data.Text == "" {
			data.Text = "Мы обновляем сайт. Пожалуйста, зайдите чуть позже."
		}
	}
	var buf bytes.Buffer
	if err := layout.Execute(&buf, data); err != nil {
		return nil
	}
	return buf.Bytes()
}

func (c Config) handler() http.Handler {
	pages := map[string][]byte{"ru": c.Preview("ru"), "en": c.Preview("en")}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		host := r.Host
		if name, _, err := net.SplitHostPort(host); err == nil {
			host = name
		}
		if !strings.EqualFold(host, c.ServerName) || r.URL.EscapedPath() != "/" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			h.Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		lang := "ru"
		pref := strings.ToLower(r.Header.Get("Accept-Language"))
		if pref != "" && !strings.HasPrefix(pref, "ru") {
			lang = "en"
		}
		if q := r.URL.Query().Get("lang"); q == "ru" || q == "en" {
			lang = q
		}
		body := pages[lang]
		h.Set("Vary", "Accept-Language")
		h.Set("Content-Language", lang)
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Content-Length", strconv.Itoa(len(body)))
		if r.Method == "GET" {
			_, _ = w.Write(body)
		}
	})
}

func (c Config) Serve(ctx context.Context) error {
	if !c.Enabled {
		return ErrDisabled
	}
	if !c.valid() {
		return ErrConfig
	}
	pair, err := c.Certificate()
	if err != nil {
		return err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if !strings.EqualFold(hello.ServerName, c.ServerName) {
			return nil, ErrCert
		}
		return pair, nil
	}}
	// Plain Listen deliberately avoids SO_REUSEPORT and any automatic
	// fallback to another interface, another port, or cleartext.
	ln, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	srv := &http.Server{Handler: c.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	err = srv.Serve(tls.NewListener(ln, cfg))
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return err
}
