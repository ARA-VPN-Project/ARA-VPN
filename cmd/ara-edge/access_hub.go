package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"aravpn/core/transportprofile"
	"aravpn/internal/accesshub"
	"aravpn/internal/portguard"
)

// All paths and the engine are chosen locally, never supplied by a panel
// request. Local panel installations can derive defaults from the Edge config.
type gateway struct {
	auto              bool
	siteName          string
	siteIP            netip.Addr
	siteRefresh       time.Time
	siteLookup        func(context.Context, string) ([]netip.Addr, error)
	siteInterfaces    func() ([]net.Addr, error)
	activeSiteIP      netip.Addr
	dp                *edgeDatapath
	dir, bin, sni, ca string
	bindIP            netip.Addr
	process           *exec.Cmd
	wait              chan error
	last              []byte
	digest            [32]byte
	current           accesshub.Status
	descriptor        []byte
	active, failed    gatewayAttempt
	failure           string
	retryAfter        time.Time
}
type gatewayKeys struct{ Private, Public, Short string }

// A failed start must not interrupt a successfully restored gateway at
// every poll. Changed inputs can still be applied on the very next poll.
type gatewayAttempt struct {
	desired, subscriptions [32]byte
	snapshot               string
	modified               [4]int64
}

func (g *gateway) fail(attempt gatewayAttempt, state string) {
	g.failed = attempt
	g.failure = state
	g.retryAfter = time.Now().Add(30 * time.Second)
	g.publish(state)
}

// Only wildcard TLS sockets need a concrete address. Never change an
// existing explicit binding or send the return VLESS hop to a remote IP.
func gatewayLocalIP(raw string, interfaces []net.Addr) netip.Addr {
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() && !addr.IsLoopback() {
		return netip.Addr{}
	}
	for _, entry := range interfaces {
		if network, ok := entry.(*net.IPNet); ok && network.IP.Equal(net.IP(addr.AsSlice())) {
			return addr
		}
	}
	return netip.Addr{}
}

func (g *gateway) listenerIP(host string) string {
	ip, err := netip.ParseAddr(host)
	if host != "" && (err != nil || !ip.Unmap().IsUnspecified()) {
		return host
	}
	if !g.bindIP.IsValid() || (host != "" && ip.Unmap().Is4() != g.bindIP.Is4()) {
		return "" // the renderer rejects unspecified addresses
	}
	return g.bindIP.String()
}

func gatewayTLSPorts(c *edgeConfig) []int {
	ports := make([]int, 0, 1+len(c.Routes))
	add := func(address string) bool {
		_, port, err := net.SplitHostPort(address)
		p, parseErr := strconv.ParseUint(port, 10, 16)
		if err != nil || parseErr != nil || p == 0 || slices.Contains(ports, int(p)) {
			return false
		}
		ports = append(ports, int(p))
		return true
	}
	if !add(c.AccessListen) {
		return nil
	}
	for _, route := range c.Routes {
		if !add(route.Listen) {
			return nil
		}
	}
	return ports
}

func (g *gateway) keys() (k gatewayKeys, err error) {
	f := filepath.Join(g.dp.configSnapshot().StateDir, "access-identity.json")
	b, err := os.ReadFile(f)
	if os.IsNotExist(err) {
		k.Private, k.Public, k.Short, err = transportprofile.NewRealityIdentity()
		if err != nil {
			return k, err
		}
		encoded, _ := json.Marshal(k)
		return k, durableFileWrite(f, encoded)
	}
	info, se := os.Lstat(f)
	if err != nil || se != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || json.Unmarshal(b, &k) != nil {
		return k, fmt.Errorf("identity unavailable")
	}
	tls := transportprofile.TLS{RealityPublicKey: k.Public, RealityShortID: k.Short, ServerName: g.sni}
	if err = tls.ValidateRealityClient(); err == nil {
		err = tls.VerifyRealityKey(k.Private)
	}
	return
}

// Allocate a permanent pair per original TLS port. Removing a route cannot
// silently move its old address to another country.
func (g *gateway) pairedPorts(opt accesshub.Settings, st *accesshub.Status) (map[int]int, error) {
	base := opt.Base
	path := filepath.Join(g.dp.configSnapshot().StateDir, fmt.Sprintf("access-ports-%d.json", base))
	assignments := map[int]int{}
	b, err := os.ReadFile(path)
	if !os.IsNotExist(err) && (err != nil || json.Unmarshal(b, &assignments) != nil || assignments == nil) {
		return nil, fmt.Errorf("port registry")
	}
	pairs, err := accesshub.AssignPorts(base, st.TLS, assignments)
	if err != nil {
		return nil, err
	}
	desired, err := accesshub.CheckPorts(opt, *st, pairs, st.Reserved)
	if err != nil {
		return nil, err
	}
	if g.process == nil || g.current.Current != opt || !slices.Equal(st.TLS, g.current.TLS) {
		var replacing portguard.Set
		if g.process != nil {
			replacing = g.current.ActivePorts()
		}
		if err = portguard.CheckSystem(desired, replacing); err != nil {
			return nil, err
		}
	}
	if len(assignments) != len(pairs) {
		v, _ := json.Marshal(pairs)
		if err := durableFileWrite(path, v); err != nil {
			return nil, err
		}
	}
	st.Pairs = pairs
	return pairs, nil
}
func (g *gateway) build(c *edgeConfig, opt accesshub.Settings) (st accesshub.Status, body, descriptor []byte, err error) {
	st = accesshub.Status{Current: opt, State: "running", Trojan: c.TrojanIngress || opt.Trojan, Reality: map[int]int{}, Hysteria: map[int]bool{}, AnyTLS: map[int]int{}}
	conf := accesshub.Config{ServerName: g.sni, CertPath: c.TLSCert, KeyPath: c.TLSKey, CAPath: g.ca, Hysteria2: opt.Hysteria2, Reality: opt.Reality, AnyTLS: opt.AnyTLS}
	st.TLS = gatewayTLSPorts(c)
	if len(st.TLS) == 0 {
		err = fmt.Errorf("invalid port")
		return
	}
	for i, p := range st.TLS {
		addr, pin := c.AccessListen, ""
		if i > 0 {
			addr, pin = c.Routes[i-1].Listen, c.Routes[i-1].ExitID
		}
		h, _, _ := net.SplitHostPort(addr)
		item := accesshub.Listener{IP: g.listenerIP(h), Port: p}
		for _, sub := range c.Subscriptions {
			if c.LocalPanel != nil && ((pin == "" && !sub.PolicyRouting) || (pin != "" && !slices.Contains(sub.LocalPinnedRoutes, pin))) {
				continue
			}
			for _, d := range sub.Devices {
				if d.UUID != "" && (d.ExpiresUnix == 0 || time.Now().Unix() < d.ExpiresUnix) {
					if c.LocalPanel == nil {
						item.UUIDs = append(item.UUIDs, d.UUID)
					} else {
						port := 0
						if pin != "" {
							port = p
						}
						item.ReturnUsers = append(item.ReturnUsers, c.gatewayUsers(&sub, d, port, opt)...)
					}
				}
			}
		}
		slices.Sort(item.UUIDs)
		conf.Listeners = append(conf.Listeners, item)
	}
	if !opt.Reality && !opt.AnyTLS && !opt.Hysteria2 {
		st.State = "idle"
		return
	}
	if !filepath.IsAbs(g.bin) || g.sni == "" {
		err = fmt.Errorf("engine settings")
		return
	}
	g.portInventory(c, &st)
	pairs, e := g.pairedPorts(opt, &st)
	if e != nil {
		err = e
		return
	}
	for i, p := range st.TLS {
		l := &conf.Listeners[i]
		if opt.Reality {
			l.RealityPort = pairs[p]
			st.Reality[p] = pairs[p]
		}
		if opt.AnyTLS {
			l.AnyTLSPort = pairs[p] + 1
			st.AnyTLS[p] = pairs[p] + 1
		}
		if opt.Hysteria2 {
			st.Hysteria[p] = true
		}
	}
	if opt.Reality {
		name, ip, e := g.realityTarget(opt.RealitySite)
		if e != nil {
			err = e
			return
		}
		conf.RealitySite, conf.RealityIP = opt.RealitySite, ip
		k, e := g.keys()
		if e != nil {
			err = e
			return
		}
		conf.PrivateKey = k.Private
		conf.ShortID = k.Short
		descriptor, _ = json.Marshal(map[string]any{"public_key": k.Public, "short_id": k.Short, "server_name": name, "ports": st.Reality})
	}
	body, err = accesshub.Render(conf)
	return
}
func (g *gateway) stop() {
	if g.process != nil {
		_ = g.process.Process.Signal(os.Interrupt)
		select {
		case <-g.wait:
		case <-time.After(2 * time.Second):
			_ = g.process.Process.Kill()
			<-g.wait
		}
		g.process = nil
	}
}
func (g *gateway) start(path string) error {
	// A slow child may read its configuration after reconcile has removed
	// the temporary name. Pass the open file so it survives that unlink.
	config, err := os.Open(path)
	if err != nil {
		return err
	}
	defer config.Close()
	cmd := exec.Command(g.bin, "run", "-c", "stdin")
	cmd.Stdin = config
	cmd.Dir = filepath.Dir(path)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
		return fmt.Errorf("gateway startup")
	case <-time.After(650 * time.Millisecond):
		g.process = cmd
		g.wait = done
		return nil
	}
}
func (g *gateway) publish(state string) {
	v := g.current
	if state != "" {
		v.State = state
	}
	v.At = time.Now().UTC()
	v.OwnSNI = g.sni
	c := g.dp.configSnapshot()
	v.Trojan = g.dp.hubTrojan.Load() || c.TrojanIngress
	// Edge TLS is independent of the optional gateway. Keep its ports
	// available for a correcting plan even if the first start failed.
	v.TLS = gatewayTLSPorts(c)
	g.portInventory(c, &v)
	g.dp.setGatewayMethods(v.Current, g.process != nil, v.Trojan)
	if g.process == nil {
		v.Reality = nil
		v.AnyTLS = nil
		v.Hysteria = nil
	}
	desc := filepath.Join(g.dir, "reality-public.json")
	if len(v.Reality) > 0 {
		if prev, _ := os.ReadFile(desc); string(prev) != string(g.descriptor) {
			if durableFileWrite(desc, g.descriptor) != nil {
				v.State = "publish_failed"
				v.Reality = nil
			}
		}
	} else {
		_ = os.Remove(desc)
	}
	b, _ := json.Marshal(v)
	_ = durableFileWrite(filepath.Join(g.dir, accesshub.StatusFile), b)
}

// A saved plan always wins, even when it disables every optional protocol.
func (g *gateway) initialSettings(missing bool) accesshub.Settings {
	opt := accesshub.Settings{Base: 30443}
	if missing && g.auto {
		opt.Trojan, opt.Hysteria2, opt.AnyTLS, opt.Reality = true, true, true, true
	}
	return opt
}

func (g *gateway) reconcile(ctx context.Context) {
	if g.process != nil {
		select {
		case <-g.wait:
			g.process = nil
			if g.failure == "" {
				g.fail(g.active, "exited")
			}
		default:
		}
	}
	raw, err := os.ReadFile(filepath.Join(g.dir, accesshub.DesiredFile))
	opt := g.initialSettings(os.IsNotExist(err))
	c := g.dp.configSnapshot()
	attempt := gatewayAttempt{desired: sha256.Sum256(raw), snapshot: c.configSnapshot, subscriptions: c.localSubscriptionsHash}
	for i, path := range []string{c.TLSCert, c.TLSKey, g.ca, g.bin} {
		if f, e := os.Stat(path); e == nil {
			attempt.modified[i] = f.ModTime().UnixNano()
		}
	}
	if attempt == g.failed && time.Now().Before(g.retryAfter) {
		g.publish(g.failure)
		return
	}
	if !os.IsNotExist(err) && (err != nil || json.Unmarshal(raw, &opt) != nil || !opt.Valid()) {
		g.fail(attempt, "invalid")
		return
	}
	st, body, descriptor, err := g.build(c, opt)
	if err != nil {
		g.fail(attempt, "invalid")
		return
	}
	digest := sha256.Sum256(append(slices.Clone(body), []byte(fmt.Sprint(attempt.modified))...))
	if len(body) == 0 {
		g.stop()
	} else if g.process == nil || digest != g.digest {
		f, err := os.CreateTemp(c.StateDir, ".ingress-*.json")
		if err != nil {
			g.fail(attempt, "storage_failed")
			return
		}
		path := f.Name()
		defer os.Remove(path)
		_, err = f.Write(body)
		if ce := f.Close(); err == nil {
			err = ce
		}
		if err != nil {
			g.fail(attempt, "storage_failed")
			return
		}
		checkCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		cmd := exec.CommandContext(checkCtx, g.bin, "check", "-c", path)
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		if cmd.Run() != nil {
			g.fail(attempt, "check_failed")
			return
		}
		g.stop()
		if g.start(path) != nil {
			if len(g.last) > 0 && durableFileWrite(path, g.last) == nil {
				_ = g.start(path)
			}
			g.fail(attempt, "bind_failed")
			return
		}
	}
	g.dp.hubTrojan.Store(opt.Trojan)
	g.active = attempt
	g.failure = ""
	g.retryAfter = time.Time{}
	g.current = st
	if !opt.Reality {
		g.siteName, g.siteIP, g.siteRefresh = "", netip.Addr{}, time.Time{}
	}
	g.activeSiteIP = g.siteIP
	g.last = body
	g.digest = digest
	g.descriptor = descriptor
	g.publish("")
}

// An unspecified listener can use a single matching public address. Never
// guess on a multi-homed machine or silently substitute a private interface.
func gatewayAutoIP(listen string, interfaces []net.Addr) netip.Addr {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return netip.Addr{}
	}
	wildcard, parseErr := netip.ParseAddr(host)
	if host != "" && (parseErr != nil || !wildcard.IsUnspecified()) {
		return gatewayLocalIP(host, interfaces)
	}
	var found netip.Addr
	for _, iface := range interfaces {
		network, ok := iface.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(network.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if !accesshub.PublicRealityIP(ip) || (host != "" && wildcard.Is4() != ip.Is4()) {
			continue
		}
		if found.IsValid() && found != ip {
			return netip.Addr{}
		}
		found = ip
	}
	return found
}

// Auto-discovery only trusts a matching TLS key pair, public chain, a
// single unambiguous SAN and a local Control database. A configured SNI
// is still checked against the certificate.
func gatewayCertificateName(c *edgeConfig, name string) string {
	pair, err := tls.LoadX509KeyPair(c.TLSCert, c.TLSKey)
	if err != nil || len(pair.Certificate) == 0 {
		return ""
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return ""
	}
	if name == "" {
		if len(leaf.DNSNames) != 1 {
			return ""
		}
		name = leaf.DNSNames[0]
	}
	if strings.Contains(name, "*") {
		return ""
	}
	chain := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return ""
		}
		chain.AddCert(cert)
	}
	if _, err = leaf.Verify(x509.VerifyOptions{DNSName: name, Intermediates: chain}); err != nil {
		return ""
	}
	return name
}

func (g *gateway) localDefaults(c *edgeConfig, explicit bool, mode string) {
	if c.LocalPanel == nil || !filepath.IsAbs(c.LocalPanel.Database) || c.LocalPanel.EdgeID == "" || c.LocalPanel.Owner == "" {
		return
	}
	db := filepath.Clean(c.LocalPanel.Database)
	if !explicit {
		if filepath.Base(db) != "control.db" || filepath.Dir(db) == "/" {
			return
		}
		file, e := os.Lstat(db)
		if e != nil || !file.Mode().IsRegular() {
			return
		}
		dir, e := os.Lstat(filepath.Dir(db))
		if e != nil || !dir.IsDir() || dir.Mode().Perm()&0022 != 0 {
			return
		}
		g.dir = filepath.Dir(db)
	}
	if g.dir == "" {
		return
	}
	if g.bin == "" {
		g.bin = "/usr/lib/ara/sing-box"
	}
	if raw, ok := os.LookupEnv("ARA_GATEWAY_BIND_IP"); !ok && !g.bindIP.IsValid() {
		addrs, _ := net.InterfaceAddrs()
		g.bindIP = gatewayAutoIP(c.AccessListen, addrs)
	} else if ok && raw == "" {
		g.bindIP = netip.Addr{}
	}
	trusted := gatewayCertificateName(c, g.sni)
	if g.sni == "" {
		g.sni = trusted
	}
	// Explicit manual deployments keep their prior policy unless opted in.
	g.auto = (!explicit && mode == "" || mode == "1") && trusted != "" && g.ca == "" && filepath.Clean(g.dir) == filepath.Dir(db)
}

func (dp *edgeDatapath) runGateway(ctx context.Context, done chan<- struct{}) {
	defer close(done)
	g := gateway{dp: dp, dir: os.Getenv("ARA_GATEWAY_DIR"), bin: os.Getenv("ARA_GATEWAY_BIN"), sni: os.Getenv("ARA_GATEWAY_SNI"), ca: os.Getenv("ARA_GATEWAY_CA")}
	_, explicit := os.LookupEnv("ARA_GATEWAY_DIR")
	g.localDefaults(dp.configSnapshot(), explicit, os.Getenv("ARA_GATEWAY_AUTO"))
	if !filepath.IsAbs(g.dir) {
		return
	}
	if raw := os.Getenv("ARA_GATEWAY_BIND_IP"); raw != "" {
		addrs, _ := net.InterfaceAddrs()
		g.bindIP = gatewayLocalIP(raw, addrs)
	}
	defer func() { g.stop(); g.publish("offline") }()
	t := time.NewTicker(4 * time.Second)
	defer t.Stop()
	for {
		g.reconcile(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
