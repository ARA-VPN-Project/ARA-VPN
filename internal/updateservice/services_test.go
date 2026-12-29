package updateservice

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A synthetic systemd and procfs let the exact discovery and readiness
// checks run without privileges, sockets, dpkg or a real service manager.
type fakeUnit struct {
	path, start, alias, status, tcp, udp string
	args, override                       string
	pid                                  int
	stopped, broken                      bool
}

type fixture struct {
	system
	t            *testing.T
	units        map[string]*fakeUnit
	restarts     []string
	deny         bool
	foreignOwner bool
}

func (f *fixture) write(p, contents string) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(contents), 0700); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) link(target, path string) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		f.t.Fatal(err)
	}
}

func setup(t *testing.T) *fixture {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, units: map[string]*fakeUnit{}}
	f.system = system{root: root, run: f.command, timeout: 80 * time.Millisecond, poll: time.Millisecond}
	f.write(f.path("/run/systemd/system/test"), "")
	return f
}

func (f *fixture) start(u *fakeUnit, deleted bool) {
	p := f.proc(u.pid)
	image := f.path(u.path)
	f.write(image, "new")
	if deleted {
		image += " (deleted)"
		f.write(image, "old")
	}
	f.link(image, p+"/exe")
	f.write(p+"/cmdline", u.path+"\x00"+strings.ReplaceAll(u.args, " ", "\x00")+"\x00")
	f.link("socket:[123]", p+"/fd/7")
	f.link("socket:[456]", p+"/fd/8")
	f.write(p+"/net/tcp", u.tcp+"0: 0100007F:FFF1 00000000:0000 0A 0 0 0 0 0 789\n")
	f.write(p+"/net/udp", u.udp)
	f.write(p+"/net/unix", "")
}

func (f *fixture) add(name, path string, changed bool, args ...string) *fakeUnit {
	u := &fakeUnit{path: path, start: path, pid: 100 + len(f.units), status: "installed", tcp: "0: 0100007F:01BB 00000000:0000 0A 0 0 0 0 0 123\n",
		udp: "1: 00000000:01BD 00000000:0000 07 0 0 0 0 0 456\n"}
	u.args = "--config /PRIVATE/config.json"
	if len(args) > 0 {
		u.args = args[0]
	}
	f.units[name] = u
	f.start(u, changed)
	return u
}

func (f *fixture) command(prog string, args ...string) (string, error) {
	last := args[len(args)-1]
	if prog == dpkg {
		if args[0] == "-S" {
			if f.foreignOwner {
				return "other: " + last, nil
			}
			return binaries[last] + ": " + last, nil
		}
		for _, u := range f.units {
			if binaries[u.path] == last {
				return u.status, nil
			}
		}
	}
	if prog == policy {
		if f.deny {
			return "", exec.Command("/bin/sh", "-c", "exit 101").Run()
		}
		return "", nil
	}
	if prog != ctl {
		f.t.Fatalf("unexpected command: %s", prog)
	}
	switch args[0] {
	case "list-units":
		var out string
		for name := range f.units {
			out += name + " loaded active running\n"
		}
		return out, nil
	case "show":
		u := f.units[last]
		if u == nil {
			f.t.Fatalf("unrelated unit %q", last)
		}
		if u.stopped {
			return "Id=" + last + "\nActiveState=inactive", nil
		}
		args := u.args
		if u.override != "" {
			args = u.override
		}
		return fmt.Sprintf("Id=%s\nNames=%s %s\nActiveState=active\nSubState=running\nMainPID=%d\nExecStart={ path=%s ; argv[]=%s %s ; }", last, last, u.alias, u.pid, u.start, u.start, args), nil
	case "try-restart":
		u := f.units[last]
		if u == nil || u.stopped {
			f.t.Fatal("would start inactive or unknown unit")
		}
		f.restarts = append(f.restarts, last)
		u.pid += 1000
		if u.broken {
			u.udp = ""
		}
		f.start(u, false)
		return "", nil
	}
	f.t.Fatalf("unexpected systemctl %s", args[0])
	return "", nil
}

func TestDaemonCommandsOnly(t *testing.T) {
	for _, tt := range []struct {
		name, exe, args string
		daemon          bool
	}{
		{nodeAccess, "ara", "node access serve", true},
		{nodeAccess, "ara", "--state-dir /PRIVATE node access serve", true},
		{nodeAccess, "ara", "update recover", false},
		{"ara-update.service", "ara", "update apply --install", false},
		{"ara-report.service", "ara", "report send", false},
		{"ara-other.service", "ara", "node access serve", false},
		{"ara-live.service", "ara-edge", "-config=/PRIVATE", true},
		{"ara-live.service", "ara-edge", "--config /PRIVATE", true},
		{"ara-live.service", "ara-edge", "--config /PRIVATE --maintain-journal=false", true},
		{"ara-live.service", "ara-edge", "-config /PRIVATE --maintain-journal", false},
		{"ara-live.service", "ara-edge", "--speedtest-exit=test -config /PRIVATE", false},
		{"ara-live.service", "ara-edge", "-probe test", false},
	} {
		t.Run(tt.args, func(t *testing.T) {
			f := setup(t)
			u := f.add(tt.name, "/usr/bin/"+tt.exe, true, tt.args)
			plan, err := f.discover([]string{tt.exe}, true, true)
			if err != nil || (len(plan.Units) > 0) != tt.daemon {
				t.Fatalf("plan=%v err=%v", plan, err)
			}
			if !tt.daemon {
				return
			}
			u.override = "update recover"
			if tt.exe == "ara-edge" {
				u.override = "--config /PRIVATE --probe=test"
			}
			if err := f.apply(plan, nil); err == nil || len(f.restarts) != 0 {
				t.Fatal("changed service command accepted")
			}
			u.override = ""
			if err := f.apply(plan, nil); err != nil || len(f.restarts) != 1 {
				t.Fatalf("valid daemon restart failed: %v", err)
			}
		})
	}
}

func TestEdgeWaitRequiresThreeStableChecks(t *testing.T) {
	f := setup(t)
	f.add("ara-live-edge.service", "/usr/bin/ara-edge", true)
	plan, err := f.discover([]string{"ara-edge"}, false, false)
	if err != nil || len(plan.Units) != 1 {
		t.Fatal("edge discovery", err)
	}
	polls := 0
	f.run = func(prog string, args ...string) (string, error) {
		if prog == ctl && args[0] == "show" && len(f.restarts) > 0 {
			polls++
		}
		return f.command(prog, args...)
	}
	if err := f.apply(plan, nil); err != nil || polls != 3 {
		t.Fatalf("edge readiness checks=%d err=%v", polls, err)
	}
}

func TestManagedUnitDiscovery(t *testing.T) {
	f := setup(t)
	f.add("ara-live-edge.service", "/usr/bin/ara-edge", true)
	u := f.add("ara-three-control.service", "/usr/bin/ara-control", true)
	u.start = "/opt/ara-three/bin/control"
	f.link(f.path(u.path), f.path(u.start))
	f.add("ara-transit@tp-test.service", "/usr/lib/ara/sing-box", true)
	f.add("ara-agent.service", "/usr/bin/ara-agent", true)
	f.add("ara-local.service", "/usr/bin/foreign", true)
	f.add("foreign.service", "/usr/bin/ara-control", true)
	f.add("ara-other.service", "/usr/bin/ara-control", true).stopped = true
	plan, err := f.discover([]string{"ara-edge", "ara-control", "ara-engine"}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Units) != 3 || len(plan.Units[0].Listeners) != 2 {
		t.Fatalf("unexpected plan %+v", plan)
	}
	b, err := json.Marshal(plan)
	if err != nil || strings.Contains(string(b), "PRIVATE") {
		t.Fatal("command line leaked")
	}
	var replay Plan
	if err := json.Unmarshal(b, &replay); err != nil {
		t.Fatal(err)
	}
	if err := f.apply(replay, nil); err != nil {
		t.Fatal(err)
	}
	want := []string{"ara-transit@tp-test.service", "ara-three-control.service", "ara-live-edge.service"}
	if !slices.Equal(f.restarts, want) {
		t.Fatalf("restarts %v", f.restarts)
	}
	if err := f.apply(replay, nil); err != nil || !slices.Equal(f.restarts, want) {
		t.Fatalf("recovery restarted up-to-date services: %v", err)
	}
}

func TestReplacedEngineAndPackageScope(t *testing.T) {
	f := setup(t)
	u := f.add("ara-three-exit.service", "/usr/lib/ara/sing-box", true)
	// dpkg replaced the inode, but both executables have the same digest.
	f.write(f.path(u.path)+" (deleted)", "new")
	u.status = "half-configured"
	if _, err := f.discover([]string{"ara-engine"}, false, false); err == nil {
		t.Fatal("unconfigured package accepted outside postinst")
	}
	plan, err := f.discover([]string{"ara-engine"}, true, false)
	if err != nil || len(plan.Units) != 1 {
		t.Fatalf("postinst: %+v %v", plan, err)
	}
	for i := 0; i < 2; i++ {
		if err := f.apply(plan, nil); err != nil || !slices.Equal(f.restarts, []string{"ara-three-exit.service"}) {
			t.Fatal("must retire a deleted engine exactly once", err, f.restarts)
		}
	}
}

func TestPostinstRespectsPolicyAndAliases(t *testing.T) {
	f := setup(t)
	f.add("ara-live-edge.service", "/usr/bin/ara-edge", true).alias = "ara-edge.service"
	f.add("ara-edge.service", "/usr/bin/ara-edge", true)
	f.add("ara-three-edge.service", "/usr/bin/ara-edge", true)
	plan, err := f.discover([]string{"ara-edge"}, true, true)
	if err != nil || len(plan.Units) != 1 || plan.Units[0].Name != "ara-three-edge.service" {
		t.Fatalf("aliases: %+v %v", plan, err)
	}
	f.write(f.path(policy), "")
	f.deny = true
	if err := f.apply(plan, nil); err != nil || len(f.restarts) > 0 {
		t.Fatal("policy ignored", err)
	}
}

func TestRestartGuardsAndReadiness(t *testing.T) {
	for _, tc := range []string{"owner", "symlink", "inactive", "unit", "journal", "udp"} {
		t.Run(tc, func(t *testing.T) {
			f := setup(t)
			u := f.add("ara-live-edge.service", "/usr/bin/ara-edge", true)
			plan, err := f.discover([]string{"ara-edge"}, false, false)
			if err != nil {
				t.Fatal(err)
			}
			switch tc {
			case "owner":
				f.foreignOwner = true
			case "symlink":
				u.start = "/usr/bin/other"
				f.write(f.path(u.start), "unrelated")
			case "inactive":
				u.stopped = true
			case "unit":
				plan.Units[0].Name = "foreign.service"
			case "udp":
				u.broken = true
			}
			err = f.apply(plan, func(unit, phase string) error {
				if tc == "journal" {
					return errors.New("journal unavailable")
				}
				return nil
			})
			if err == nil {
				t.Fatal("unsafe or incomplete restart accepted")
			}
			if tc != "udp" && len(f.restarts) > 0 {
				t.Fatal("unexpected restart")
			}
		})
	}
}

func TestPairUpgradeScope(t *testing.T) {
	f := setup(t)
	f.add("ara-backbone@demo-edge.service", standbyBinary, true, "run --instance demo-edge")
	f.add("ara-backbone@other-exit.service", standbyBinary, true, "run --instance different-exit")
	f.add("ara-backbone@trial-exit.service", standbyBinary, true, "test --instance trial-exit")
	f.add("ara-backbone@demo-exit.service", standbyBinary, true, "run --instance demo-exit --extra")
	f.add("ara-foreign.service", standbyBinary, true, "run --instance demo-edge")
	f.add("ara-other-node.service", "/usr/lib/ara/sing-box", true)
	p, err := f.discover([]string{"ara-engine"}, false, false)
	if err != nil || len(p.Units) != 2 || p.Units[0].Name != "ara-backbone@demo-edge.service" {
		t.Fatal(p, err)
	}
	if err := f.apply(p, nil); err != nil || !slices.Equal(f.restarts, []string{"ara-backbone@demo-edge.service", "ara-other-node.service"}) {
		t.Fatal(err, f.restarts)
	}
	p, err = f.discover([]string{"ara-edge"}, false, false)
	if err != nil || len(p.Units) != 0 {
		t.Fatal("unrelated update", p, err)
	}
}
