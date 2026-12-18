// Package accesshub configures optional authenticated ingress adapters.
// Return connections preserve each device budget and listener port.
package accesshub

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"aravpn/core/routing"
	"aravpn/core/transportprofile"
	"github.com/google/uuid"
)

type Listener struct {
	IP                            string
	Port, RealityPort, AnyTLSPort int
	UUIDs                         []string     `json:"-"` // standalone Edge
	ReturnUsers                   []ReturnUser `json:"-"` // local panel
}

// ReturnUser separates a public protocol-specific login from the short-lived
// credential used for its one internal VLESS connection to Edge.
type ReturnUser struct {
	UUID       string `json:"-"`
	Method     string
	ReturnUUID string `json:"-"`
}

type Config struct {
	ServerName, CertPath, KeyPath, CAPath string
	PrivateKey                            string `json:"-"`
	ShortID                               string
	Listeners                             []Listener
	Hysteria2, Reality, AnyTLS            bool
	RealitySite                           string
	RealityIP                             netip.Addr
}

func HysteriaPassword(id string) string { return credential("hysteria2", id) }
func AnyTLSPassword(id string) string   { return credential("anytls", id) }

func credential(protocol, id string) string {
	h := sha256.Sum256([]byte("ara/" + protocol + "/v1/" + strings.ToLower(id)))
	return hex.EncodeToString(h[:])
}

// Only globally routable unicast, never a private range, NAT64 prefix,
// local service, 6to4 address or documentation/special-use address.
func PublicRealityIP(ip netip.Addr) bool {
	if ip.Zone() != "" || !ip.IsGlobalUnicast() || routing.IsNonGlobal(ip) {
		return false
	}
	ip = ip.Unmap()
	if ip.Is4() {
		return true
	}
	for _, prefix := range []string{"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"} {
		if netip.MustParsePrefix(prefix).Contains(ip) {
			return false
		}
	}
	return netip.MustParsePrefix("2000::/3").Contains(ip)
}

func (c Config) validate() error {
	if !c.AnyTLS && !c.Reality && !c.Hysteria2 || len(c.Listeners) == 0 {
		return errors.New("VALIDATION_FAILED: select listeners and protocols / выберите входы и протоколы")
	}
	t := transportprofile.TLS{ServerName: c.ServerName}
	if err := t.Validate(); err != nil {
		return errors.New("VALIDATION_FAILED: invalid TLS server name / неверное имя TLS")
	}
	if ((c.Hysteria2 || c.AnyTLS) && (!filepath.IsAbs(c.CertPath) || !filepath.IsAbs(c.KeyPath))) || (c.CAPath != "" && !filepath.IsAbs(c.CAPath)) {
		return errors.New("VALIDATION_FAILED: absolute TLS paths required / укажите абсолютные пути TLS")
	}
	if c.Reality {
		data, err := base64.RawURLEncoding.Strict().DecodeString(c.PrivateKey)
		if err != nil || len(c.PrivateKey) != 43 || len(data) != 32 || string(data) == string(make([]byte, 32)) {
			return errors.New("VALIDATION_FAILED: invalid REALITY key / неверный ключ REALITY")
		}
		private, err := ecdh.X25519().NewPrivateKey(data)
		if err != nil {
			return errors.New("VALIDATION_FAILED: invalid REALITY key / неверный ключ REALITY")
		}
		t.RealityPublicKey = base64.RawURLEncoding.EncodeToString(private.PublicKey().Bytes())
		t.RealityShortID = c.ShortID
		if err = t.ValidateRealityClient(); err != nil {
			return err
		}
	}
	endpoints := make(map[netip.AddrPort]bool)
	for _, ln := range c.Listeners {
		ip, err := netip.ParseAddr(ln.IP)
		if err != nil || ip.Zone() != "" || ip.Unmap().IsUnspecified() || ip.Unmap().IsMulticast() {
			return errors.New("VALIDATION_FAILED: explicit Edge IP required / укажите конкретный IP входа")
		}
		ports := []int{ln.Port}
		if c.Reality {
			ports = append(ports, ln.RealityPort)
		}
		if c.AnyTLS {
			ports = append(ports, ln.AnyTLSPort)
		}
		for _, port := range ports {
			addr := netip.AddrPortFrom(ip.Unmap(), uint16(port))
			if port <= 0 || port > 65535 || endpoints[addr] {
				return errors.New("VALIDATION_FAILED: overlapping or invalid listener / конфликт или ошибка порта входа")
			}
			endpoints[addr] = true
		}
	}
	return nil
}

// Some protocols require at least one account. Keep empty listeners stable
// within a process, without publishing an identity or granting it a route.
var idleID = sync.OnceValue(uuid.NewString)

// Keep rendered JSON stable on input reordering. A scoped user can never
// fall back to the standalone listener's shared credential behavior.
func gatewayUsers(ln Listener) ([]ReturnUser, error) {
	invalid := errors.New("VALIDATION_FAILED: invalid gateway device / неверный идентификатор устройства")
	canonical := func(raw string) string {
		id, err := uuid.Parse(raw)
		if err != nil || len(raw) != 36 || id == uuid.Nil || id.String() == idleID() {
			return ""
		}
		return id.String()
	}
	var users []ReturnUser
	if len(ln.ReturnUsers) != 0 {
		if len(ln.UUIDs) != 0 {
			return nil, invalid
		}
		seen := make(map[[2]string]bool)
		used := make(map[string]bool)
		for _, user := range ln.ReturnUsers {
			user.UUID, user.ReturnUUID = canonical(user.UUID), canonical(user.ReturnUUID)
			key := [2]string{user.UUID, user.Method}
			if user.UUID == "" || user.ReturnUUID == "" || user.UUID == user.ReturnUUID ||
				(user.Method != "hysteria2" && user.Method != "anytls" && user.Method != "reality") ||
				seen[key] || used[user.ReturnUUID] {
				return nil, invalid
			}
			seen[key], used[user.ReturnUUID] = true, true
			users = append(users, user)
		}
		for _, u := range users {
			if used[u.UUID] {
				return nil, invalid
			}
		}
	} else {
		seen := make(map[string]bool)
		for _, raw := range ln.UUIDs {
			id := canonical(raw)
			if id == "" {
				return nil, invalid
			}
			if !seen[id] {
				seen[id] = true
				users = append(users, ReturnUser{UUID: id, ReturnUUID: id})
			}
		}
	}
	if len(users) == 0 {
		return []ReturnUser{{UUID: idleID(), ReturnUUID: idleID()}}, nil
	}
	slices.SortFunc(users, func(a, b ReturnUser) int {
		if a.UUID != b.UUID {
			return strings.Compare(a.UUID, b.UUID)
		}
		return strings.Compare(a.Method, b.Method)
	})
	return users, nil
}

type object = map[string]any

// Render returns secrets. Callers must store only in a private runtime
// directory, with mode 0600. Never display this JSON in a plan or log.
func Render(c Config) ([]byte, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	var inbounds, outbounds, rules []object
	primary := c.Listeners[0]
	site, err := transportprofile.RealitySite(c.RealitySite)
	if err != nil {
		return nil, err
	}
	handshake := object{"server": primary.IP, "server_port": primary.Port}
	if site != "" {
		if !c.Reality || !PublicRealityIP(c.RealityIP) {
			return nil, errors.New("VALIDATION_FAILED: unsafe REALITY site / неверный адрес REALITY")
		}
		for _, ln := range c.Listeners {
			if addr, e := netip.ParseAddr(ln.IP); e == nil && addr.Unmap() == c.RealityIP.Unmap() {
				return nil, errors.New("VALIDATION_FAILED: recursive REALITY target / адрес REALITY ведёт на этот же сервер")
			}
		}
		handshake = object{"server": c.RealityIP.Unmap().String(), "server_port": 443}
	} else {
		if c.RealityIP.IsValid() {
			return nil, errors.New("VALIDATION_FAILED: unexpected REALITY target / лишний адрес REALITY")
		}
		site = c.ServerName
	}
	trust := object{"enabled": true, "server_name": c.ServerName}
	if c.CAPath != "" {
		trust["certificate_path"] = c.CAPath
	}
	cert := object{"enabled": true, "server_name": c.ServerName, "certificate_path": c.CertPath, "key_path": c.KeyPath}
	reality := object{"enabled": true, "server_name": site, "reality": object{
		"enabled": true, "private_key": c.PrivateKey, "short_id": []string{c.ShortID},
		"handshake": handshake,
	}}
	for i, ln := range c.Listeners {
		users, err := gatewayUsers(ln)
		if err != nil {
			return nil, err
		}
		var hUsers, aUsers, rUsers []object
		tag := fmt.Sprintf("access-%d", i)
		for j, u := range users {
			name := fmt.Sprintf("device-%d-%d", i, j)
			if u.UUID == idleID() {
				name = "reserved-idle"
			}
			var tags []string
			if c.Hysteria2 && (u.Method == "" || u.Method == "hysteria2") {
				tags = append(tags, tag+"-hy2")
				hUsers = append(hUsers, object{"name": name, "password": HysteriaPassword(u.UUID)})
			}
			if c.Reality && (u.Method == "" || u.Method == "reality") {
				tags = append(tags, tag+"-reality")
				rUsers = append(rUsers, object{"name": name, "uuid": u.UUID})
			}
			if c.AnyTLS && (u.Method == "" || u.Method == "anytls") {
				tags = append(tags, tag+"-anytls")
				aUsers = append(aUsers, object{"name": name, "password": AnyTLSPassword(u.UUID)})
			}
			if len(tags) == 0 {
				return nil, errors.New("VALIDATION_FAILED: disabled gateway protocol / выключенный протокол шлюза")
			}
			out := fmt.Sprintf("edge-%d-%d", i, j)
			outbounds = append(outbounds, object{"type": "vless", "tag": out,
				"server": ln.IP, "server_port": ln.Port, "tls": trust,
				"uuid": u.ReturnUUID, "packet_encoding": "",
			})
			if u.UUID != idleID() {
				rules = append(rules, object{"inbound": tags, "auth_user": []string{name}, "action": "route", "outbound": out})
			}
		}
		// An enabled but unselected protocol must neither offer a real
		// device nor acquire another protocol's route. No rule matches idle.
		if len(hUsers) == 0 {
			hUsers = []object{{"name": "reserved-idle", "password": HysteriaPassword(idleID())}}
		}
		if len(aUsers) == 0 {
			aUsers = []object{{"name": "reserved-idle", "password": AnyTLSPassword(idleID())}}
		}
		if len(rUsers) == 0 {
			rUsers = []object{{"name": "reserved-idle", "uuid": idleID()}}
		}
		add := func(kind, suffix string, port int, users []object, tls object) {
			inbounds = append(inbounds, object{"type": kind, "tag": tag + suffix, "listen": ln.IP, "listen_port": port, "users": users, "tls": tls})
		}
		if c.Hysteria2 {
			add("hysteria2", "-hy2", ln.Port, hUsers, cert)
		}
		if c.Reality {
			add("vless", "-reality", ln.RealityPort, rUsers, reality)
		}
		if c.AnyTLS {
			add("anytls", "-anytls", ln.AnyTLSPort, aUsers, cert)
		}
	}
	rules = append(rules, object{"action": "reject"})
	return json.Marshal(object{
		"log":      object{"level": "warn"},
		"inbounds": inbounds, "outbounds": outbounds, "route": object{"rules": rules},
	})
}
