//go:build linux

package manager

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"aravpn/internal/backbone"
)

const (
	ip            = "/usr/sbin/ip"
	wg            = "/usr/bin/wg"
	nft           = "/usr/sbin/nft"
	ctl           = "/usr/bin/systemctl"
	stateRoot     = "/etc/ara-backbone"
	runRoot       = "/run/ara-backbone"
	routeProtocol = "242"
)

func execTool(ctx context.Context, data []byte, tool string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat"}
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.Output()
	if err != nil {
		// wg errors can contain key material. Never forward commands, stdout or
		// stderr into a panel, the system journal, or a CLI error envelope.
		action := ""
		if len(args) > 0 {
			action = args[0]
		}
		return nil, fmt.Errorf("%s %s: %w", filepath.Base(tool), action, err)
	}
	return out, nil
}
func execute(ctx context.Context, tool string, args ...string) error {
	_, err := execTool(ctx, nil, tool, args...)
	return err
}
func ipJSON(ctx context.Context, v any, args ...string) error {
	b, err := execTool(ctx, nil, ip, append([]string{"-j", "-4"}, args...)...)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

type network struct {
	plan               backbone.Plan
	side, dir, private string
	local, remote      backbone.Peer
	physical           string
	directUDP          *net.UDPConn
	mtu                int
	owner              resources
	route              string
}
type resources struct {
	Pair    backbone.Pair `json:"pair"`
	Side    string        `json:"side"`
	Token   string        `json:"token"`
	Claimed bool          `json:"claimed,omitempty"`
}

func newNetwork(plan backbone.Plan, side, dir, key string) *network {
	a, b := plan.Config.Peers(side)
	return &network{plan: plan, side: side, dir: dir, private: key, local: a, remote: b}
}

func (n *network) preflight(ctx context.Context) error {
	p := n.plan.Config
	if err := p.Validate(); err != nil {
		return err
	}
	for _, exe := range []string{ip, wg, nft} {
		fi, err := os.Stat(exe)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0111 == 0 {
			return fmt.Errorf("required tool missing / установите %s", exe)
		}
	}
	var route []struct {
		Dev     string
		PrefSrc string
	}
	if err := ipJSON(ctx, &route, "route", "get", n.remote.IPv4.String()); err != nil || len(route) != 1 || route[0].Dev == "" || route[0].Dev == "lo" {
		return errors.New("no route to peer / нет маршрута до второго узла")
	}
	n.physical = route[0].Dev
	if route[0].PrefSrc != "" && route[0].PrefSrc != n.local.IPv4.String() {
		return errors.New("unexpected source IPv4 on the ordinary path / проверьте исходный IPv4 обычного маршрута")
	}
	if err := n.checkOriginalRoutes(ctx); err != nil {
		return err
	}
	phys, err := net.InterfaceByName(n.physical)
	if err != nil || phys.Flags&net.FlagUp == 0 {
		return errors.New("uplink unavailable / сетевой интерфейс недоступен")
	}
	n.mtu = phys.MTU
	addresses, err := phys.Addrs()
	if err != nil {
		return err
	}
	local := false
	for _, a := range addresses {
		if pref, e := netip.ParsePrefix(a.String()); e == nil && pref.Addr() == n.local.IPv4 {
			local = true
		}
	}
	if !local {
		return errors.New("public IPv4 must be assigned directly on the uplink / внешний IPv4 должен принадлежать интерфейсу этого узла")
	}
	var routes []struct {
		Dst   string
		Table any
	}
	if err := ipJSON(ctx, &routes, "route", "show", "table", "all"); err != nil {
		return err
	}
	for _, r := range routes {
		if fmt.Sprint(r.Table) == strconv.Itoa(n.plan.Table) {
			return errors.New("policy table busy / таблица маршрутов занята")
		}
		if r.Dst == "default" || r.Dst == "" {
			continue
		}
		dest := r.Dst
		if !strings.Contains(dest, "/") {
			dest += "/32"
		}
		if prefix, err := netip.ParsePrefix(dest); err == nil && prefix.Bits() > 0 && prefix.Overlaps(p.Subnet) {
			return errors.New("private subnet overlaps an existing route / подсеть туннеля пересекается с действующим маршрутом")
		}
	}
	var rules []struct {
		Priority int
		Table    any
		Dst      string
	}
	if err := ipJSON(ctx, &rules, "rule", "show"); err != nil {
		return err
	}
	for _, r := range rules {
		if (r.Priority >= n.plan.Preference && r.Priority < n.plan.Preference+32) || fmt.Sprint(r.Table) == strconv.Itoa(n.plan.Table) {
			return errors.New("policy priority or table busy / номер пары занят")
		}
	}
	if execute(ctx, nft, "list", "table", "inet", tableName(p)) == nil {
		return errors.New("firewall table busy / таблица фильтрации занята")
	}
	for _, lane := range p.Lanes(n.side) {
		if _, err := p.MaxMTU(lane, n.mtu); err != nil {
			return err
		}
		for _, dev := range []string{lane.Outer, lane.WG} {
			if _, err := net.InterfaceByName(dev); err == nil {
				return fmt.Errorf("device already exists / интерфейс уже существует: %s", dev)
			}
		}
		for _, netw := range []string{"udp4", "udp6"} {
			if netw == "udp6" {
				if _, e := os.Stat("/proc/net/udp6"); e != nil {
					continue
				}
			}
			sock, e := net.ListenUDP(netw, &net.UDPAddr{Port: lane.Port})
			if e != nil {
				return fmt.Errorf("UDP %d unavailable / порт занят", lane.Port)
			}
			sock.Close()
		}
	}
	// Validate before modifying kernel state, including kernels without nft.
	_, err = execTool(ctx, []byte(firewall(p, n.side, "check")), nft, "-c", "-f", "-")
	return err
}

func (n *network) table() string { return strconv.Itoa(n.plan.Table) }
func (n *network) addDevice(ctx context.Context, name string, args ...string) error {
	if err := execute(ctx, ip, append([]string{"link", "add", "dev", name}, args...)...); err != nil {
		return fmt.Errorf("create %s: %w", name, err)
	}
	if err := execute(ctx, ip, "link", "set", "dev", name, "alias", "ara-"+n.owner.Token); err != nil {
		_ = execute(context.Background(), ip, "link", "del", "dev", name)
		return err
	}
	return nil
}

func putPeer(ctx context.Context, dev string, local, peer netip.Addr, mtu int) error {
	if err := execute(ctx, ip, "addr", "add", local.String()+"/32", "peer", peer.String()+"/32", "dev", dev); err != nil {
		return err
	}
	return execute(ctx, ip, "link", "set", "dev", dev, "mtu", strconv.Itoa(mtu), "up")
}

func (n *network) addLane(ctx context.Context, lane backbone.Lane) error {
	if err := n.addDevice(ctx, lane.Outer, "type", lane.Kind, "local", n.local.IPv4.String(), "remote", n.remote.IPv4.String(), "dev", n.physical, "ttl", "64"); err != nil {
		return err
	}
	if err := putPeer(ctx, lane.Outer, lane.OuterIP, lane.OuterPeer, n.mtu-lane.Overhead); err != nil {
		return err
	}
	if err := n.addDevice(ctx, lane.WG, "type", "wireguard"); err != nil {
		return err
	}
	mtu, err := n.plan.Config.MaxMTU(lane, n.mtu)
	if err != nil {
		return err
	}
	// Linux may reject a packet with the public source address on the
	// encrypted return path under strict reverse path filtering. Change only
	// our newly created WG device to loose mode, never the WAN or all/default.
	for _, key := range []string{"all", lane.WG} {
		raw, err := os.ReadFile("/proc/sys/net/ipv4/conf/" + key + "/rp_filter")
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(raw)) == "1" {
			if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+lane.WG+"/rp_filter", []byte("2\n"), 0600); err != nil {
				return err
			}
			break
		}
	}
	err = execute(ctx, wg, "set", lane.WG, "private-key", n.private, "listen-port", strconv.Itoa(lane.Port), "peer", n.remote.PublicKey,
		"allowed-ips", lane.ProbePeer.String()+"/32,"+n.remote.IPv4.String()+"/32", "endpoint", netip.AddrPortFrom(lane.OuterPeer, uint16(lane.Port)).String())
	if err != nil {
		return err
	}
	return putPeer(ctx, lane.WG, lane.ProbeIP, lane.ProbePeer, mtu)
}

func (n *network) setup(ctx context.Context, trial bool) error {
	unlock, err := networkLock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if err := n.checkOtherInstances(); err != nil {
		return err
	}
	if err := n.preflight(ctx); err != nil {
		return err
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	n.owner = resources{Pair: n.plan.Config, Side: n.side, Token: hex.EncodeToString(random[:])}
	if err := writeJSON(filepath.Join(n.dir, "owner.json"), n.owner, 0600); err != nil {
		return err
	}
	if _, err := execTool(ctx, []byte(firewall(n.owner.Pair, n.side, n.owner.Token)), nft, "-f", "-"); err != nil {
		return err
	}
	// A ruleset reload can remove the table while leaving our ip rules.
	// The local journal lets cleanup release exactly the claimed resources.
	n.owner.Claimed = true
	if err := writeJSON(filepath.Join(n.dir, "owner.json"), n.owner, 0600); err != nil {
		return err
	}
	for _, lane := range n.plan.Config.Lanes(n.side) {
		if err := n.addLane(ctx, lane); err != nil {
			return err
		}
	}
	if !trial {
		for _, rule := range n.rules("add") {
			if err := execute(ctx, ip, rule...); err != nil {
				return fmt.Errorf("policy rule: %w", err)
			}
		}
	}
	n.route = backbone.Direct
	return nil
}

func (n *network) guard(action string) []string {
	return []string{"-4", "route", action, "unreachable", n.remote.IPv4.String() + "/32", "table", n.table(), "metric", "42760", "proto", routeProtocol}
}
func (n *network) unroute() []string {
	return []string{"-4", "route", "del", n.remote.IPv4.String() + "/32", "table", n.table(), "metric", "40", "proto", routeProtocol}
}

// An empty table falls through to the original route. During an emergency
// the higher-metric unreachable host route prevents an accidental fallthrough
// if both paths are lost. There is never a new default route.
func (n *network) switchTo(ctx context.Context, next string) error {
	if n.route == next {
		return nil
	}
	if n.route == backbone.Direct && next != backbone.Direct {
		if err := execute(ctx, ip, n.guard("add")...); err != nil {
			return fmt.Errorf("protect emergency route: %w", err)
		}
	}
	if next == backbone.Direct || next == "unavailable" {
		if n.route == backbone.IPIP || n.route == backbone.GRE {
			if err := execute(ctx, ip, n.unroute()...); err != nil {
				return err
			}
		}
		if next == backbone.Direct {
			if err := execute(ctx, ip, n.guard("del")...); err != nil {
				return err
			}
		}
	} else {
		dev := n.routeDev(next)
		if dev == "" {
			return errors.New("unknown emergency route")
		}
		if err := execute(ctx, ip, n.routeArgs("replace", dev)...); err != nil {
			return err
		}
	}
	n.route = next
	return nil
}

func ownsTable(ctx context.Context, t, token string) (bool, error) {
	raw, err := execTool(ctx, nil, nft, "-j", "list", "tables")
	if err != nil {
		return false, err
	}
	var obj struct {
		Nftables []struct {
			Table struct{ Family, Name, Comment string }
		}
	}
	if err = json.Unmarshal(raw, &obj); err != nil {
		return false, err
	}
	for _, v := range obj.Nftables {
		if v.Table.Name == t && v.Table.Family == "inet" {
			if v.Table.Comment == "ara-"+token {
				return true, nil
			}
			raw, err = execTool(ctx, nil, nft, "-j", "list", "table", "inet", t)
			if err != nil {
				return false, err
			}
			var body struct {
				Nftables []struct{ Table struct{ Comment string } }
			}
			if json.Unmarshal(raw, &body) == nil {
				for _, v := range body.Nftables {
					if v.Table.Comment == "ara-"+token {
						return true, nil
					}
				}
			}
			return false, errors.New("firewall table owner changed / таблица принадлежит другой службе")
		}
	}
	return false, nil
}

// Replays only exact operations for the recorded pair. Never delete an
// unrelated device or remove another operator's policy table.
func cleanup(dir string) error {
	file := filepath.Join(dir, "owner.json")
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var old resources
	if json.Unmarshal(data, &old) != nil || len(old.Token) != 32 || !backbone.ValidSide(old.Side) {
		return errors.New("invalid network ownership record")
	}
	plan, err := old.Pair.Plan()
	if err != nil {
		return err
	}
	n := newNetwork(plan, old.Side, dir, "")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	unlock, err := networkLock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	table := tableName(old.Pair)
	owned, err := ownsTable(ctx, table, old.Token)
	if err != nil {
		return err
	}
	var devices []string
	for _, lane := range old.Pair.Lanes(old.Side) {
		for _, dev := range []string{lane.WG, lane.Outer} {
			if _, e := net.InterfaceByName(dev); e != nil {
				continue
			}
			var rows []struct{ IfAlias string }
			raw, e := execTool(ctx, nil, ip, "-j", "link", "show", "dev", dev)
			if e != nil || json.Unmarshal(raw, &rows) != nil || len(rows) != 1 || rows[0].IfAlias != "ara-"+old.Token {
				return fmt.Errorf("refusing to delete unowned interface %s", dev)
			}
			devices = append(devices, dev)
		}
	}
	if owned || old.Claimed {
		// Individual resources may be absent after a partial setup. Match the
		// full selectors, then verify the resulting state instead of ignoring
		// an unsuccessful cleanup or broadly flushing the policy table.
		for _, rule := range n.rules("del") {
			_ = execute(ctx, ip, rule...)
		}
		_ = execute(ctx, ip, n.unroute()...)
		_ = execute(ctx, ip, n.guard("del")...)
		if err := n.checkRules(ctx, false); err != nil {
			return err
		}
	}
	for _, dev := range devices {
		if err := execute(ctx, ip, "link", "del", "dev", dev); err != nil {
			return err
		}
	}
	if owned {
		if err := execute(ctx, nft, "delete", "table", "inet", table); err != nil {
			return err
		}
	}
	return os.Remove(file)
}

// Serialize only local resource changes. No peer I/O or systemd operations
// run under this lock. The second preflight closes races between pairs.
func networkLock(ctx context.Context) (func(), error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for {
		release, err := lock(filepath.Join(runRoot, "network.lock"))
		if err == nil {
			return release, nil
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// A stopped installation can start again at boot. Reserve its policy slot,
// address range and listeners even when there are no live kernel objects.
// The same check runs before staging and under the creation lock.
func (n *network) checkOtherInstances() error {
	for _, path := range []string{filepath.Join(stateRoot, "*-"+n.side, "active.json"), filepath.Join(runRoot, "*-"+n.side, "owner.json")} {
		files, err := filepath.Glob(path)
		if err != nil {
			return err
		}
		for _, file := range files {
			id := filepath.Base(filepath.Dir(file))
			if id == n.plan.Config.Name+"-"+n.side {
				continue
			}
			var other installation
			// Different record types carry the same pair header, but have
			// separate, strictly validated schemas.
			if filepath.Base(file) == "active.json" {
				err = readJSON(file, &other)
			} else {
				var owned resources
				err = readJSON(file, &owned)
				other.Pair, other.Side = owned.Pair, owned.Side
			}
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			if other.Side != n.side || other.Pair.Name+"-"+n.side != id {
				return errors.New("inconsistent local pair record / проверьте параметры соседней пары")
			}
			if err := n.checkOverlap(other.Pair); err != nil {
				return err
			}
		}
	}
	return nil
}

func (n *network) checkOverlap(other backbone.Pair) error {
	p := n.plan.Config
	switch {
	case p.LinkID != "" && p.LinkID == other.LinkID:
		return errors.New("link already has a managed pair / для связи уже настроена другая пара")
	case p.Slot == other.Slot || p.Subnet.Overlaps(other.Subnet) || p.Port <= other.Port+2 && other.Port <= p.Port+2:
		return errors.New("another pair reserves this slot, network or port / проверьте номер пары, подсеть и порты")
	}
	// A UDP listener on one pair must not mask an ordinary service on
	// another, even if the two exit addresses differ.
	overlap := func(a, b backbone.Pair) bool {
		for _, port := range a.UDP {
			if port >= b.Port && port <= b.Port+2 {
				return true
			}
		}
		return false
	}
	if overlap(p, other) || overlap(other, p) {
		return errors.New("service port conflicts with a tunnel listener / порт канала занят другой парой")
	}
	_, remote := other.Peers(n.side)
	if remote.IPv4 == n.remote.IPv4 {
		return errors.New("the peer already has a pair, edit that pair instead / для этого адреса уже есть пара, измените её параметры")
	}
	return nil
}

// The default path and the per-port paths must agree before the first
// activation. An existing operator policy must be migrated separately.
func (n *network) checkOriginalRoutes(ctx context.Context) error {
	field := "dport"
	if n.side == backbone.Exit {
		field = "sport"
	}
	for index, list := range [][]int{n.plan.Config.TCP, n.plan.Config.UDP} {
		for _, port := range list {
			var routes []struct {
				Dev   string
				Table any
			}
			proto := []string{"tcp", "udp"}[index]
			err := ipJSON(ctx, &routes, "route", "get", n.remote.IPv4.String(), "from", n.local.IPv4.String(), "ipproto", proto, field, strconv.Itoa(port))
			if err != nil || len(routes) != 1 || routes[0].Dev != n.physical || !ordinaryTable(routes[0].Table) {
				return fmt.Errorf("existing route conflict for %s %d / проверьте действующие маршруты этого порта", proto, port)
			}
		}
	}
	return nil
}
func ordinaryTable(name any) bool {
	return name == nil || fmt.Sprint(name) == "main" || fmt.Sprint(name) == "254"
}

// Rule slots are exclusively reserved by preflight. Check every slot rather
// than treating a default route or a successful ping as proof of ownership.
func (n *network) checkRules(ctx context.Context, running bool) error {
	// Filter before decoding ports. Other services may own rules with ranges.
	var rules []json.RawMessage
	if err := ipJSON(ctx, &rules, "rule", "show"); err != nil {
		return err
	}
	var expected []policyRule
	if running {
		expected = n.selectors()
	}
	need := len(expected)
	var slots [32]int
	for _, raw := range rules {
		var key struct{ Priority int }
		if err := json.Unmarshal(raw, &key); err != nil {
			return err
		}
		index := key.Priority - n.plan.Preference
		if index < 0 || index >= len(slots) {
			continue
		}
		slots[index]++
		if index < need {
			var rule policyRule
			if json.Unmarshal(raw, &rule) != nil || !rule.matches(expected[index]) {
				return errors.New("pair policy changed unexpectedly / изменилось правило маршрутизации пары")
			}
		}
	}
	for i, found := range slots {
		if i < need && found != 1 || i >= need && found != 0 {
			return errors.New("unexpected policy rule, check the pair slot / проверьте оставшиеся правила пары")
		}
	}
	if running {
		return nil
	}
	var routes []struct {
		Table    any
		Protocol any
	}
	if err := ipJSON(ctx, &routes, "route", "show", "table", "all"); err != nil {
		return err
	}
	for _, r := range routes {
		if fmt.Sprint(r.Table) == n.table() && fmt.Sprint(r.Protocol) == routeProtocol {
			return errors.New("pair route still present / не удалось убрать маршрут пары")
		}
	}
	return nil
}

func (n *network) checkOwnership(ctx context.Context) error {
	owned, err := ownsTable(ctx, tableName(n.plan.Config), n.owner.Token)
	if err != nil {
		return err
	}
	if !owned {
		return errors.New("pair firewall missing / правила фильтрации пары удалены")
	}
	if err := n.checkRules(ctx, true); err != nil {
		return err
	}
	if err := n.auditRoutes(ctx); err != nil {
		return err
	}
	for _, l := range n.plan.Config.Lanes(n.side) {
		for _, dev := range []string{l.Outer, l.WG} {
			if _, err := net.InterfaceByName(dev); err != nil {
				return fmt.Errorf("pair device missing / интерфейс недоступен: %s", dev)
			}
		}
	}
	return nil
}
