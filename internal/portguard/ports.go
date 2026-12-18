// Package portguard compares listener reservations on ONE host. Outbound
// addresses belong to a different namespace and must never be added here.
package portguard

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

type Use string

const (
	Access   Use = "клиентский вход|client ingress"
	Route    Use = "закреплённый маршрут|pinned route"
	Direct   Use = "прямой выход|direct route"
	Socks    Use = "вход SOCKS|SOCKS ingress"
	Adapter  Use = "межузловой адаптер SOCKS|transit SOCKS adapter"
	Exit     Use = "межузловой вход Exit|transit Exit listener"
	Admin    Use = "панель управления|management panel"
	Reality  Use = "REALITY|REALITY"
	AnyTLS   Use = "AnyTLS|AnyTLS"
	Hysteria Use = "Hysteria2|Hysteria2"
	Other    Use = "другая служба|another service"
)

type Binding struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	UDP  bool   `json:"udp,omitempty"`
	Use  Use    `json:"use"`
}

func Parse(addr string, use Use) (Binding, error) {
	host, text, e := net.SplitHostPort(addr)
	p, err := strconv.Atoi(text)
	if e != nil || err != nil || p < 1 || p > 65535 || strings.ContainsAny(host, " /\n\t\r") {
		return Binding{}, fmt.Errorf("VALIDATION_FAILED: укажите адрес и порт 1–65535 / specify an address and port 1–65535")
	}
	return Binding{Host: host, Port: p, Use: use}, nil
}

func normalize(host string) string {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().String()
	}
	if strings.EqualFold(host, "localhost") {
		return "127.0.0.1"
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

func (a Binding) Overlaps(b Binding) bool {
	if a.Port != b.Port || a.UDP != b.UDP {
		return false
	}
	x, y := normalize(a.Host), normalize(b.Host)
	if x == y || x == "" || y == "" || x == "::" || y == "::" {
		return true
	}
	return x == "0.0.0.0" && !strings.Contains(y, ":") || y == "0.0.0.0" && !strings.Contains(x, ":")
}
func Conflict(port int, udp bool, old, next Use) error {
	proto := "TCP"
	if udp {
		proto = "UDP"
	}
	a, b, _ := strings.Cut(string(old), "|")
	c, d, _ := strings.Cut(string(next), "|")
	return fmt.Errorf("PORT_CONFLICT: Порт %d/%s уже использует %s. Выберите другой порт (%s). / Port %d/%s is used by %s. Choose a different port (%s).", port, proto, a, c, port, proto, b, d)
}

type Set []Binding

func (s *Set) Add(b Binding) error {
	if b.Port < 1 || b.Port > 65535 {
		return fmt.Errorf("VALIDATION_FAILED: порт вне диапазона 1–65535 / port outside 1–65535")
	}
	for _, a := range *s {
		if a.Overlaps(b) {
			return Conflict(b.Port, b.UDP, a.Use, b.Use)
		}
	}
	*s = append(*s, b)
	return nil
}
func (s *Set) AddTCP(addr string, use Use) error {
	if addr == "" {
		return nil
	}
	b, err := Parse(addr, use)
	if err != nil {
		return err
	}
	return s.Add(b)
}

// A loopback target is an adapter already listening on this host. Several
// routes can deliberately use the same adapter. Remote SOCKS targets do not bind here.
func (s *Set) Adapter(addr string) error {
	b, err := Parse(addr, Adapter)
	if err != nil || !net.ParseIP(normalize(b.Host)).IsLoopback() {
		return nil
	}
	for _, a := range *s {
		if a.Use == Adapter && a.Overlaps(b) {
			return nil
		}
	}
	return s.Add(b)
}
