//go:build linux

package manager

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"aravpn/internal/backbone"
	"golang.org/x/sys/unix"
)

type changeRequest struct {
	pref Preference
	done chan bool
}

func listenControl(ctx context.Context, dir string, uid int, changes chan<- changeRequest) (net.Listener, error) {
	path := filepath.Join(dir, "control.sock")
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err == nil && uid != 0 {
		err = os.Chown(path, uid, -1)
	}
	if err != nil {
		listener.Close()
		return nil, err
	}
	go func() {
		for {
			c, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			handleChange(ctx, c, uid, changes)
			c.Close()
		}
	}()
	return listener, nil
}

func handleChange(ctx context.Context, c *net.UnixConn, uid int, changes chan<- changeRequest) {
	raw, err := c.SyscallConn()
	if err != nil {
		return
	}
	var cred *unix.Ucred
	if raw.Control(func(fd uintptr) { cred, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }) != nil || cred == nil || cred.Uid != 0 && int(cred.Uid) != uid {
		return
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	b, err := bufio.NewReaderSize(c, 1024).ReadSlice('\n')
	if err != nil {
		return
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	req := changeRequest{done: make(chan bool, 1)}
	if d.Decode(&req.pref) != nil {
		return
	}
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	_ = c.SetDeadline(time.Now().Add(11 * time.Second))
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
		return
	case changes <- req:
	}
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
		return
	case ok := <-req.done:
		_ = json.NewEncoder(c).Encode(map[string]bool{"ok": ok})
	}
}

// Hold the source port without listening. The normal ephemeral allocator
// must not give an application the dedicated direct-check reply tuple.
func (n *network) reserveProbePort() (func(), error) {
	if n.side != backbone.Edge || n.plan.Config.LinkID == "" {
		return func() {}, nil
	}
	closeUDP := func() {}
	if len(n.plan.Config.UDP) > 0 {
		addr := netip.AddrPortFrom(n.local.IPv4, uint16(n.plan.Config.Port+2))
		u, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
		if err != nil {
			return nil, fmt.Errorf("UDP probe port %d busy / порт проверки UDP занят", addr.Port())
		}
		n.directUDP = u
		closeUDP = func() { u.Close() }
	}
	if len(n.plan.Config.TCP) == 0 {
		return closeUDP, nil
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		closeUDP()
		return nil, err
	}
	closeFD := func() { _ = unix.Close(fd); closeUDP() }
	if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err == nil {
		err = unix.Bind(fd, &unix.SockaddrInet4{Addr: n.local.IPv4.As4(), Port: n.plan.Config.Port + 2})
	}
	if err != nil {
		closeFD()
		return nil, fmt.Errorf("TCP probe port %d is busy / порт проверки TCP занят", n.plan.Config.Port+2)
	}
	return closeFD, nil
}

// Check the original TCP and QUIC services outside the policy route. This is only
// evidence to attempt a direct retry, never an application health result.
// The subsequent Edge canaries are authoritative.
func (n *network) directCheck(ctx context.Context, tcp, udp []int) reachability {
	p := n.plan.Config
	ctx, cancel := context.WithTimeout(ctx, 1100*time.Millisecond)
	defer cancel()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: n.local.IPv4.AsSlice(), Port: p.Port + 2}, Control: func(_, _ string, raw syscall.RawConn) error {
		var err error
		if e := raw.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1) }); e != nil {
			return e
		}
		return err
	}}
	// A filtered first port must not starve a working second service.
	var mu sync.Mutex
	var group sync.WaitGroup
	result := make(reachability)
	if len(udp) > 0 && n.directUDP != nil {
		group.Go(func() {
			replies := n.checkQUIC(ctx, udp)
			mu.Lock()
			for port, d := range replies {
				result[port] = d
			}
			mu.Unlock()
		})
	}
	for _, port := range tcp {
		group.Go(func() {
			start := time.Now()
			c, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(n.remote.IPv4.String(), strconv.Itoa(port)))
			if err != nil {
				return
			}
			elapsed := time.Since(start)
			_ = c.(*net.TCPConn).SetLinger(0)
			c.Close()
			mu.Lock()
			result[directPort{"tcp", port}] = elapsed
			mu.Unlock()
		})
	}
	group.Wait()
	return result
}

func observe(inst installation, now time.Time) backbone.DirectReport {
	if inst.StatusFile != "" {
		data, err := readLimited(inst.StatusFile, 4<<20)
		if err == nil {
			report := backbone.ReadDirectReport(bytes.NewReader(data), inst.Pair.LinkID, now)
			if !report.CoveredBy(inst.Pair) {
				return backbone.DirectReport{State: "ports_changed"}
			}
			return report
		}
	}
	return backbone.DirectReport{State: "unknown"}
}

func healthy(s backbone.Status) bool {
	if !s.PeerConfirmed || len(s.Paths) == 0 {
		return false
	}
	for _, p := range s.Paths {
		if p.RTT == nil || !p.Handshake || p.MTU < 1280 {
			return false
		}
	}
	return true
}

func runPair(ctx context.Context, id string, inst installation, trial bool, until time.Time) (last backbone.Status, runErr error) {
	if err := inst.validateFor(id, trial); err != nil {
		return last, err
	}
	if err := verifyKey(ctx, inst, id); err != nil {
		return last, err
	}
	dir := filepath.Join(runRoot, id)
	plan, err := inst.Pair.Plan()
	if err != nil {
		return last, err
	}
	unlock, err := lock(filepath.Join(dir, "running.lock"))
	if err != nil {
		return last, err
	}
	defer unlock()
	if err = cleanup(dir); err != nil {
		return last, err
	}
	n := newNetwork(plan, inst.Side, dir, filepath.Join(stateRoot, id, "private.key"))
	defer func() { runErr = errors.Join(runErr, cleanup(dir)) }()
	if err = n.setup(ctx, trial); err != nil {
		return last, err
	}
	if !trial {
		release, err := n.reserveProbePort()
		if err != nil {
			return last, err
		}
		defer release()
	}
	saved := filepath.Join(stateDir, id, "choice.json")
	choice := initial(plan)
	if !trial {
		var previous decision
		if e := readJSON(saved, &previous); e == nil && previous.Hash == plan.Hash && previous.validate(plan, inst.StatusFile != "" || inst.Side == backbone.Exit) == nil {
			choice = previous
		}
	}
	if !trial && choice.Emergency {
		// During restart do not expose the selected flows to the main table
		// while waiting for the first authenticated round trip.
		if err := n.switchTo(ctx, "unavailable"); err != nil {
			return last, err
		}
	}
	var control control
	control.set(choice, time.Now())
	var signal atomic.Uint32
	signal.Store(choice.signal())
	var monitors []*monitor
	for _, l := range inst.Pair.Lanes(inst.Side) {
		m, e := openMonitor(ctx, n, l, &signal)
		if e != nil {
			return last, e
		}
		defer m.socket.Close()
		monitors = append(monitors, m)
	}
	changes := make(chan changeRequest)
	if inst.Side == backbone.Edge && !trial {
		listener, e := listenControl(ctx, dir, inst.PanelUID, changes)
		if e != nil {
			return last, e
		}
		defer listener.Close()
	}
	statusFile := filepath.Join(dir, "status.json")
	if !trial {
		// Leave installed paths visible as stale even if systemd stops us.
		// An uncommitted candidate must never survive as an installed pair.
		defer func() { runErr = errors.Join(runErr, markStopped(id)) }()
	}
	ticker := time.NewTicker(backbone.ProbeEvery)
	defer ticker.Stop()
	consecutive := 0
	routeChanged := time.Now()
	var lastAudit time.Time
	var request *changeRequest
	for {
		if err := ctx.Err(); err != nil {
			return last, err
		}
		if !until.IsZero() && time.Now().After(until) {
			var committed installation
			if readJSON(filepath.Join(stateRoot, id, "active.json"), &committed) != nil || !sameInstall(committed, inst) {
				return last, errors.New("candidate expired before confirmation / истекло время подтверждения")
			}
			until = time.Time{}
		}
		if !trial && (lastAudit.IsZero() || time.Since(lastAudit) >= 30*time.Second) {
			if err := n.checkOwnership(ctx); err != nil {
				return last, err
			}
			lastAudit = time.Now()
		}
		samples, peer := measureAll(ctx, monitors, trial || control.current.Emergency || last.DirectHealth == "down")
		if err := ctx.Err(); err != nil {
			return last, err
		}
		now := time.Now()
		report := backbone.DirectReport{State: "unknown"}
		var check func() reachability
		if !trial && inst.Side == backbone.Edge && inst.StatusFile != "" {
			report = observe(inst, now)
			if tcp, udp := report.RecoveryPorts(inst.Pair); len(tcp)+len(udp) > 0 {
				check = func() reachability { return n.directCheck(ctx, tcp, udp) }
			}
		}
		last = control.decide(plan, inst.Side, now, samples, peer, report.State, report.At, check)
		if trial {
			last.Trial = true
			signal.Store(withRoute(control.current, last.Route))
		}
		if !trial {
			last.AutoAvailable = inst.StatusFile != "" && plan.Config.LinkID != ""
			if n.route != last.Route {
				if err = n.switchTo(ctx, last.Route); err != nil {
					return last, err
				}
				routeChanged = time.Now()
			}
			if inst.Side == backbone.Edge && inst.StatusFile != "" {
				last.TransportHealth = transportHealth(last, report.State, report.At, routeChanged)
			}
			if control.current != choice {
				if err = writeJSON(saved, control.current, 0600); err != nil {
					return last, err
				}
				choice = control.current
			}
			signal.Store(withRoute(control.current, last.Route))
			if err = writeJSON(statusFile, last, 0644); err != nil {
				return last, err
			}
			if request != nil {
				request.done <- true
				request = nil
			}
		} else {
			if healthy(last) {
				consecutive++
			} else {
				consecutive = 0
			}
			if consecutive >= 2 {
				// The other side may have started its round later. Leave both
				// responders up for two more complete rounds before cleanup.
				select {
				case <-ctx.Done():
					return last, ctx.Err()
				case <-time.After(2*backbone.ProbeEvery + probeBudget):
					// The trial confirmed both peers without installing any policy.
					last.Route, last.Active, last.Emergency = "trial", "", false
					return last, nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return last, ctx.Err()
		case <-ticker.C:
		case req := <-changes:
			if req.pref.validate(plan, inst.StatusFile != "" && plan.Config.LinkID != "") != nil {
				req.done <- false
			} else {
				control.change(req.pref, time.Now())
				request = &req
			}
		}
	}
}

func runInstalled(ctx context.Context, id string) error {
	var inst installation
	var until time.Time
	var next candidate
	file := filepath.Join(runRoot, id, "candidate.json")
	if err := readJSON(file, &next); err == nil && time.Now().Before(next.Until) {
		inst = next.Install
		until = next.Until
	} else if err := readJSON(filepath.Join(stateRoot, id, "active.json"), &inst); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("cannot read pair / проверьте параметры пары: %w", err)
	}
	_, err := runPair(ctx, id, inst, false, until)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

// Keep the UDP source socket reserved. Accept only current replies from
// plan endpoints. Neither late replies nor arbitrary UDP count as a success.
func (n *network) checkQUIC(ctx context.Context, ports []int) reachability {
	result := make(reachability)
	u := n.directUDP
	deadline, _ := ctx.Deadline()
	if deadline.IsZero() || u.SetDeadline(deadline) != nil {
		return result
	}
	pending := make(map[netip.AddrPort][]byte)
	start := time.Now()
	for _, port := range ports {
		addr := netip.AddrPortFrom(n.remote.IPv4, uint16(port))
		question, err := quicQuestion()
		if err != nil {
			continue
		}
		if _, err = u.WriteToUDPAddrPort(question, addr); err == nil {
			pending[addr] = question
		}
	}
	b := make([]byte, 1500)
	for count := 0; len(pending) > 0 && count < 64 && ctx.Err() == nil; count++ {
		size, addr, err := u.ReadFromUDPAddrPort(b)
		if err != nil {
			break
		}
		if q, ok := pending[addr]; ok && quicReply(q, b[:size]) {
			result[directPort{"quic", int(addr.Port())}] = time.Since(start)
			delete(pending, addr)
		}
	}
	return result
}
