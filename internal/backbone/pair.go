package backbone

// A pair is a host-to-host transport below existing ARA profiles. The same
// reviewed public document is used on both machines. No secrets, commands,
// file names or arbitrary routes are accepted from the control plane.
import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	Auto         = "auto"
	Direct       = "direct"
	Emergency    = "emergency"
	IPIP         = "ipip"
	GRE          = "gre"
	Edge         = "edge"
	Exit         = "exit"
	MaxDocument  = 8192
	FailureAfter = 15 * time.Second
	ReturnAfter  = 3 * time.Minute
	ProbeEvery   = 3 * time.Second
	StaleAfter   = 12 * time.Second
)

type Peer struct {
	IPv4      netip.Addr `json:"ipv4"`
	PublicKey string     `json:"public_key"`
}

type Pair struct {
	Version   int          `json:"version"`
	Name      string       `json:"name"`
	LinkID    string       `json:"link_id,omitempty"`
	Mode      string       `json:"mode"`
	Edge      Peer         `json:"edge"`
	Exit      Peer         `json:"exit"`
	Subnet    netip.Prefix `json:"subnet"`
	Slot      int          `json:"slot"`
	Port      int          `json:"wg_port"`
	Paths     []string     `json:"paths"`
	TCP       []int        `json:"tcp,omitempty"`
	UDP       []int        `json:"udp,omitempty"`
	RescueSSH bool         `json:"rescue_ssh,omitempty"`
	MTU       int          `json:"mtu,omitempty"`
}

type Plan struct {
	Config        Pair   `json:"config"`
	Hash          string `json:"hash"`
	Table         int    `json:"table"`
	Preference    int    `json:"first_rule"`
	FailSeconds   int    `json:"fail_after_seconds"`
	ReturnSeconds int    `json:"return_after_seconds"`
}

var pairName = regexp.MustCompile(`^[a-z][a-z0-9]{0,7}$`)
var linkID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

func ValidName(name string) bool { return pairName.MatchString(name) }
func ValidSide(side string) bool { return side == Edge || side == Exit }
func Instance(name, side string) (string, error) {
	if !ValidName(name) || !ValidSide(side) {
		return "", errors.New("use a short lowercase name and side edge or exit / укажите короткое имя и сторону edge или exit")
	}
	return name + "-" + side, nil
}

// Reject unknown/duplicated properties rather than applying a different
// meaning to the document seen by a reviewer or a web client.
func Decode(data []byte) (Pair, error) {
	var p Pair
	bad := errors.New("invalid public pair JSON / проверьте JSON с открытыми параметрами пары")
	if len(data) == 0 || len(data) > MaxDocument {
		return p, bad
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
		return Pair{}, bad
	}
	tokens := json.NewDecoder(bytes.NewReader(data))
	var check func(int) bool
	check = func(depth int) bool {
		if depth > 3 {
			return false
		}
		tok, err := tokens.Token()
		if err != nil || tok == nil {
			return false
		}
		if tok != json.Delim('{') && tok != json.Delim('[') {
			return true
		}
		keys := map[string]bool{}
		for tokens.More() {
			if tok == json.Delim('{') {
				k, e := tokens.Token()
				key, ok := k.(string)
				if e != nil || !ok || key != strings.ToLower(key) || keys[key] {
					return false
				}
				keys[key] = true
			}
			if !check(depth + 1) {
				return false
			}
		}
		_, err = tokens.Token()
		return err == nil
	}
	if !check(0) {
		return Pair{}, bad
	}
	return p, p.Validate()
}

func ValidKey(k string) bool {
	b, e := base64.StdEncoding.Strict().DecodeString(k)
	return e == nil && len(b) == 32 && base64.StdEncoding.EncodeToString(b) == k && !bytes.Equal(b, make([]byte, 32))
}
func (p Pair) Validate() error {
	if p.Version != 1 || !ValidName(p.Name) || p.LinkID != "" && !linkID.MatchString(p.LinkID) {
		return errors.New("expected version 1 and a name of 1–8 lowercase letters or digits starting with a letter / версия 1, имя из 1–8 латинских строчных букв и цифр, первая буква")
	}
	if p.Mode != Emergency && p.Mode != Direct && p.Mode != Auto || p.Mode == Auto && p.LinkID == "" {
		return errors.New("select direct, emergency or auto with an ARA link / автоматическому режиму нужна связь ARA")
	}
	if !p.Subnet.Addr().Is4() || !p.Subnet.Addr().IsPrivate() || p.Subnet.Bits() != 28 || p.Subnet != p.Subnet.Masked() {
		return errors.New("reserve an unused aligned RFC1918 /28 / укажите свободную частную сеть с префиксом 28")
	}
	for _, host := range []Peer{p.Edge, p.Exit} {
		if !host.IPv4.Is4() || !host.IPv4.IsGlobalUnicast() || host.IPv4.As4()[0] == 0 || host.IPv4.As4()[0] >= 224 || p.Subnet.Contains(host.IPv4) {
			return errors.New("the pair needs two directly assigned IPv4 addresses outside its private subnet / нужны IPv4 обоих узлов за пределами подсети туннеля")
		}
		if !ValidKey(host.PublicKey) {
			return errors.New("a WireGuard public key is missing or invalid / проверьте открытые ключи WireGuard")
		}
	}
	if p.Edge.IPv4 == p.Exit.IPv4 || p.Edge.PublicKey == p.Exit.PublicKey {
		return errors.New("addresses and public keys must differ / нужны разные адреса и ключи")
	}
	if len(p.Paths) < 1 || len(p.Paths) > 2 || len(p.Paths) == 2 && p.Paths[0] == p.Paths[1] {
		return errors.New("specify one or two distinct paths / укажите один или два разных пути")
	}
	for _, v := range p.Paths {
		if v != IPIP && v != GRE {
			return errors.New("path must be ipip or gre / выберите ipip или gre")
		}
	}
	if p.Slot < 1 || p.Slot > 500 || p.Port < 1024 || p.Port > 65533 || (p.MTU != 0 && (p.MTU < 1280 || p.MTU > 1408)) {
		return errors.New("expected slot 1–500, WG port 1024–65533 and automatic MTU or 1280–1408 / проверьте номер пары, порт и MTU")
	}
	if n := len(p.TCP) + len(p.UDP); n < 1 || n > 16 {
		return errors.New("select 1–16 dedicated service ports / выберите от 1 до 16 портов каналов")
	}
	for i, list := range [][]int{p.TCP, p.UDP} {
		for j, port := range list {
			if (port < 1024 && port != 443) || port > 65535 || slices.Contains(list[:j], port) || (i == 1 && port >= p.Port && port <= p.Port+2) || (i == 0 && port == p.Port+2) {
				return errors.New("use distinct service ports 443 or 1024–65535 outside reserved UDP ports / нужны уникальные порты каналов без пересечения с UDP туннеля")
			}
		}
	}
	return nil
}

func (p Pair) Plan() (Plan, error) {
	if err := p.Validate(); err != nil {
		return Plan{}, err
	}
	p.TCP = slices.Clone(p.TCP)
	p.UDP = slices.Clone(p.UDP)
	p.Paths = slices.Clone(p.Paths)
	slices.Sort(p.TCP)
	slices.Sort(p.UDP)
	b, err := json.Marshal(p)
	if err != nil {
		return Plan{}, err
	}
	h := sha256.Sum256(b)
	return Plan{Config: p, Hash: hex.EncodeToString(h[:]), Table: 51000 + p.Slot, Preference: 9000 + p.Slot*32, FailSeconds: int(FailureAfter / time.Second), ReturnSeconds: int(ReturnAfter / time.Second)}, nil
}

type Lane struct {
	Kind, Outer, WG                        string
	OuterIP, OuterPeer, ProbeIP, ProbePeer netip.Addr
	Port, Overhead                         int
}

func (p Pair) Peers(side string) (Peer, Peer) {
	if side == Edge {
		return p.Edge, p.Exit
	}
	return p.Exit, p.Edge
}

// Interface names, addresses and ports depend on the protocol, never on
// priority. Reversing the preference on two hosts cannot swap endpoints.
func (p Pair) Lanes(side string) []Lane {
	address := func(i byte) netip.Addr { b := p.Subnet.Addr().As4(); b[3] += i; return netip.AddrFrom4(b) }
	var result []Lane
	for _, kind := range p.Paths {
		var offset byte
		overhead := 20
		if kind == GRE {
			offset = 2
			overhead = 24
		}
		a, b := offset+5, offset+6
		if side == Exit {
			a, b = b, a
		}
		suffix := fmt.Sprintf("%s-%s", p.Name, kind[:1])
		result = append(result, Lane{Kind: kind, Outer: "arao-" + suffix, WG: "araw-" + suffix, Port: p.Port + int(offset/2),
			OuterIP: address(a), OuterPeer: address(b), ProbeIP: address(a - 4), ProbePeer: address(b - 4), Overhead: overhead})
	}
	return result
}

func (p Pair) MaxMTU(lane Lane, physical int) (int, error) {
	// Reserve the outer IPv4 header (+ GRE), IPv4/UDP/WireGuard and padding.
	n := min(1408, (physical-lane.Overhead-60)/16*16)
	if p.MTU > 0 {
		n = min(n, p.MTU)
	}
	if n < 1280 {
		return 0, errors.New("path MTU is too small / недостаточный MTU")
	}
	return n, nil
}
