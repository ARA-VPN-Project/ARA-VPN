// Package updateservice restarts only running systemd services backed by
// executables owned by the ARA packages in an update transaction.
package updateservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Plan records the original active set across dpkg and recovery. No command
// lines, environment variables or service configuration are retained.
type Plan struct {
	Units      []Unit `json:"units"`
	maintainer bool
}

type Unit struct {
	Name      string   `json:"name"`
	Binary    string   `json:"binary"`
	Listeners []string `json:"listeners,omitempty"`
}

var binaries = map[string]string{
	"/usr/bin/ara":           "ara",
	"/usr/bin/ara-agent":     "ara",
	"/usr/bin/ara-control":   "ara-control",
	"/usr/bin/ara-edge":      "ara-edge",
	"/usr/bin/ara-testpoint": "ara-edge",
	"/usr/lib/ara/sing-box":  "ara-engine",
	standbyBinary:            "ara-engine",
}

var unitName = regexp.MustCompile("^ara-[A-Za-z0-9][A-Za-z0-9_.:@-]*[.]service$")
var standard = []string{"ara-agent.service", "ara-control.service", "ara-edge.service"}

func validUnit(name string) bool { return len(name) <= 255 && unitName.MatchString(name) }

const nodeAccess = "ara-node-access.service"
const standbyBinary = "/usr/bin/ara-backbone"

var standbyID = regexp.MustCompile("^[a-z][a-z0-9]{0,7}-(edge|exit)$")

func matchesService(binary, name string) bool {
	switch binary {
	case "/usr/bin/ara":
		return name == nodeAccess
	case standbyBinary:
		id, ok := strings.CutPrefix(name, "ara-backbone@")
		return ok && standbyID.MatchString(strings.TrimSuffix(id, ".service")) && strings.HasSuffix(id, ".service")
	}
	return !strings.HasPrefix(name, "ara-backbone@")
}

// Only the socket-backed node helper is a long-lived ara command. Never
// restart the updater itself, a report sender or a one-off Edge task.
func daemonCommand(exe string, argv []string) bool {
	if len(argv) < 2 {
		return false
	}
	args := argv[1:]
	if exe == standbyBinary {
		return len(args) == 3 && args[0] == "run" && args[1] == "--instance" && standbyID.MatchString(args[2])
	}
	if exe == "/usr/bin/ara" {
		if len(args) == 5 && args[0] == "--state-dir" {
			args = args[2:]
		}
		return slices.Equal(args, []string{"node", "access", "serve"})
	}
	for _, arg := range args {
		flag, value, set := strings.Cut(arg, "=")
		switch flag {
		case "--maintain-journal", "-maintain-journal":
			if disabled, err := strconv.ParseBool(value); set && err == nil && !disabled {
				continue
			}
			return false
		case "--speedtest-exit", "-speedtest-exit", "--probe", "-probe":
			return false
		}
	}
	return true
}

// CheckPackages binds a recovered service snapshot to this transaction.
// Apply also verifies the live owner and process immediately before use.
func (p Plan) CheckPackages(packages []string) error {
	seen := make(map[string]bool)
	for _, u := range p.Units {
		pkg, ok := binaries[u.Binary]
		if !ok || !validUnit(u.Name) || !matchesService(u.Binary, u.Name) || seen[u.Name] || !slices.Contains(packages, pkg) {
			return errors.New("invalid or out-of-scope ARA service")
		}
		seen[u.Name] = true
	}
	return nil
}

type system struct {
	root          string
	run           func(string, ...string) (string, error)
	timeout, poll time.Duration
}

func live() system {
	return system{root: "/", run: command, timeout: 120 * time.Second, poll: 500 * time.Millisecond}
}

func command(program string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	data, err := cmd.Output()
	return strings.TrimSpace(string(data)), err
}

const ctl = "/usr/bin/systemctl"
const dpkg = "/usr/bin/dpkg-query"
const policy = "/usr/sbin/policy-rc.d"

// Discover snapshots the live unit set before the verified packages replace
// their executables. Only packages in this transaction can be selected.
func Discover(packages []string) (Plan, error) {
	return live().discover(packages, false, false)
}

func (s system) path(path string) string { return filepath.Join(s.root, path) }

func (s system) owns(bin string, configuring bool) bool {
	pkg, ok := binaries[bin]
	if !ok {
		return false
	}
	out, err := s.run(dpkg, "-S", bin)
	if err != nil || out != pkg+": "+bin {
		return false
	}
	status, err := s.run(dpkg, "-W", "-f=${db:Status-Status}", pkg)
	return err == nil && (status == "installed" || status == "triggers-pending" ||
		status == "triggers-awaited" || configuring && status == "half-configured")
}

type process struct {
	binary   string
	pid      int
	standard bool
	unlinked bool
}

func (s system) proc(pid int) string {
	return s.path("/proc/" + strconv.Itoa(pid))
}

var notRunning = errors.New("unit not running")

func (s system) inspect(name string) (process, error) {
	var p process
	if !validUnit(name) {
		return p, errors.New("invalid ARA unit")
	}
	out, err := s.run(ctl, "show", "--property=Id,Names,ActiveState,SubState,MainPID,ExecStart", "--", name)
	if err != nil {
		return p, errors.New("systemd inspection failed")
	}
	props := make(map[string]string)
	for line := range strings.SplitSeq(out, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			props[k] = v
		}
	}
	if props["Id"] != name {
		return p, errors.New("unexpected systemd unit identity")
	}
	if props["ActiveState"] != "active" || props["SubState"] != "running" {
		return p, notRunning
	}
	p.pid, err = strconv.Atoi(props["MainPID"])
	if err != nil || p.pid <= 1 {
		return p, errors.New("invalid main PID")
	}
	exe, err := os.Readlink(filepath.Join(s.proc(p.pid), "exe"))
	if err != nil {
		return p, errors.New("cannot identify running program")
	}
	// dpkg may already have unlinked the old executable. Resolve ExecStart
	// independently so an unrelated replacement will never be started.
	exe, p.unlinked = strings.CutSuffix(exe, " (deleted)")
	exe, err = filepath.Rel(s.root, exe)
	if err != nil {
		return p, errors.New("invalid process executable path")
	}
	exe = "/" + exe
	if _, known := binaries[exe]; !known || !matchesService(exe, name) {
		return p, nil
	}
	start, ok := strings.CutPrefix(props["ExecStart"], "{ path=")
	declared, rest, found := strings.Cut(start, " ;")
	if !ok || !found || !filepath.IsAbs(declared) {
		return p, errors.New("unverified ExecStart")
	}
	path, err := filepath.EvalSymlinks(s.path(declared))
	if err != nil || path != s.path(exe) {
		return p, errors.New("ExecStart differs from running program")
	}
	if exe == "/usr/bin/ara" || exe == "/usr/bin/ara-edge" || exe == standbyBinary {
		// Check both the running process and the command systemd would
		// start after daemon-reload. Neither argument list is persisted.
		raw, err := os.ReadFile(filepath.Join(s.proc(p.pid), "cmdline"))
		if err != nil {
			return p, errors.New("cannot verify service command")
		}
		_, args, ok := strings.Cut(rest, "argv[]=")
		args, _, _ = strings.Cut(args, " ;")
		declaredArgs := strings.Fields(args)
		runningArgs := strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
		if !ok || !daemonCommand(exe, declaredArgs) || !daemonCommand(exe, runningArgs) {
			return p, nil
		}
		if exe == standbyBinary && (runningArgs[3] != declaredArgs[3] || name != "ara-backbone@"+runningArgs[3]+".service") {
			return p, nil
		}
	}
	p.binary = exe
	p.standard = slices.Contains(standard, name)
	for _, alias := range strings.Fields(props["Names"]) {
		p.standard = p.standard || slices.Contains(standard, alias)
	}
	return p, nil
}

func (s system) discover(packages []string, maintainer, skipStandard bool) (Plan, error) {
	plan := Plan{Units: []Unit{}, maintainer: maintainer}
	if _, err := os.Stat(s.path("/run/systemd/system")); os.IsNotExist(err) {
		return plan, nil // no system manager in a chroot or container
	}
	out, err := s.run(ctl, "list-units", "--type=service", "--state=running", "--no-legend", "--no-pager", "--plain", "--full", "ara-*.service")
	if err != nil {
		return Plan{}, errors.New("cannot list running ARA services")
	}
	for line := range strings.SplitSeq(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || !validUnit(fields[0]) {
			continue
		}
		name := fields[0]
		p, err := s.inspect(name)
		if errors.Is(err, notRunning) {
			continue
		}
		if err != nil {
			return Plan{}, fmt.Errorf("%s: %w", name, err)
		}
		if p.binary == "" || skipStandard && p.standard || !slices.Contains(packages, binaries[p.binary]) {
			continue
		}
		if !s.owns(p.binary, maintainer) {
			return Plan{}, fmt.Errorf("%s: cannot confirm package ownership", name)
		}
		listeners, err := s.listeners(p.pid)
		if err != nil {
			return Plan{}, fmt.Errorf("%s: cannot inspect listening sockets", name)
		}
		plan.Units = append(plan.Units, Unit{Name: name, Binary: p.binary, Listeners: listeners})
	}
	// One adapter at a time; make exits and management ready before Edge.
	order := []string{standbyBinary, "/usr/lib/ara/sing-box", "/usr/bin/ara-testpoint", "/usr/bin/ara-control", "/usr/bin/ara-agent", "/usr/bin/ara", "/usr/bin/ara-edge"}
	slices.SortFunc(plan.Units, func(a, b Unit) int {
		if n := slices.Index(order, a.Binary) - slices.Index(order, b.Binary); n != 0 {
			return n
		}
		return strings.Compare(a.Name, b.Name)
	})
	return plan, nil
}

func digest(path string) ([32]byte, error) {
	var sum [32]byte
	f, err := os.Open(path)
	if err != nil {
		return sum, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return sum, err
	}
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func (s system) allowed(name string) (bool, error) {
	info, err := os.Stat(s.path(policy))
	if os.IsNotExist(err) {
		return true, nil
	}
	if err != nil {
		return false, errors.New("cannot inspect policy-rc.d")
	}
	if info.Mode()&0111 == 0 {
		return true, nil
	}
	_, err = s.run(policy, name, "restart")
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 101 {
		return false, nil
	}
	if err != nil {
		return false, errors.New("policy-rc.d failed")
	}
	return true, nil
}

// Apply revalidates the live process and package identity before each action.
// The callback records restart intents and results in the update journal.
func (p Plan) Apply(record func(unit, phase string) error) error {
	return live().apply(p, record)
}

func (s system) apply(plan Plan, record func(string, string) error) error {
	if record == nil {
		record = func(string, string) error { return nil }
	}
	for _, u := range plan.Units {
		if !validUnit(u.Name) || !s.owns(u.Binary, plan.maintainer) {
			return errors.New("unverified ARA restart plan")
		}
		current, err := s.inspect(u.Name)
		if err != nil || current.binary != u.Binary {
			return fmt.Errorf("%s: unit stopped or changed", u.Name)
		}
		installed, err := digest(s.path(u.Binary))
		if err != nil {
			return fmt.Errorf("%s: cannot read installed binary", u.Name)
		}
		running, err := digest(filepath.Join(s.proc(current.pid), "exe"))
		if err != nil {
			return fmt.Errorf("%s: cannot read active binary", u.Name)
		}
		// dpkg can replace a program with byte-identical contents (typically
		// the pinned engine). Refresh that process too, so no running unit
		// holds an unlinked package file after a successful upgrade.
		if installed == running && !current.unlinked {
			// A previous attempt can have replaced the process but failed while
			// waiting for sockets. Retrying recovery must still check them.
			if len(u.Listeners) > 0 {
				found, err := s.listeners(current.pid)
				if err != nil || !containsListeners(found, u.Listeners) {
					if err := s.wait(u, 0, installed); err != nil {
						return fmt.Errorf("%s: readiness check failed", u.Name)
					}
				}
			}
			continue
		}
		if plan.maintainer {
			ok, err := s.allowed(u.Name)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
		}
		if err := record(u.Name, "intent"); err != nil {
			return err
		}
		_, err = s.run(ctl, "try-restart", "--no-block", "--", u.Name)
		if err == nil {
			err = s.wait(u, current.pid, installed)
		}
		if err != nil {
			if jerr := record(u.Name, "failed"); jerr != nil {
				return jerr
			}
			return fmt.Errorf("%s: restart or readiness check failed", u.Name)
		}
		if err := record(u.Name, "ready"); err != nil {
			return err
		}
	}
	return nil
}

func (s system) wait(u Unit, oldPID int, installed [32]byte) error {
	required := 2
	if u.Binary == "/usr/bin/ara-edge" {
		// Span the initial 650 ms gateway startup window at 500 ms per poll.
		required = 3
	}
	previous, consecutive := 0, 0
	for deadline := time.Now().Add(s.timeout); time.Now().Before(deadline); time.Sleep(s.poll) {
		p, err := s.inspect(u.Name)
		if err == nil && !p.unlinked && p.binary == u.Binary && p.pid != oldPID {
			found, err := s.listeners(p.pid)
			if err == nil && containsListeners(found, u.Listeners) {
				if previous != p.pid {
					previous, consecutive = p.pid, 0
				}
				consecutive++
				if consecutive >= required {
					hash, err := digest(filepath.Join(s.proc(p.pid), "exe"))
					if err == nil && hash == installed {
						return nil
					}
					return errors.New("wrong process image")
				}
				continue
			}
		}
		previous = 0
	}
	return errors.New("service readiness timed out")
}
