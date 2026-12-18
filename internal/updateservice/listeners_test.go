package updateservice

import (
	"encoding/hex"
	"fmt"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"
)

// The parent and its gateway share a network namespace. The two TCP
// endpoints belong to REALITY and AnyTLS. Hysteria2 uses the same port
// as an IPv6 wildcard TCP listener on Edge. Socket inodes change on restart.
func addGateway(f *fixture, u *fakeUnit, tasks, deleted bool) string {
	f.t.Helper()
	pid := u.pid + 10
	main, child := f.proc(u.pid), f.proc(pid)
	exe := f.path("/usr/lib/ara/sing-box")
	if deleted {
		exe += " (deleted)"
	}
	f.link(exe, child+"/exe")
	if tasks {
		f.write(fmt.Sprintf("%s/task/%d/children", main, u.pid), "")
		// One transient process has already exited.
		f.write(fmt.Sprintf("%s/task/%d/children", main, u.pid+1), fmt.Sprintf("%d %d %d ", pid, pid+1, pid+2))
	} else {
		f.write(child+"/status", fmt.Sprintf("Name:\tsing-box\nPPid:\t%d\n", u.pid))
		f.write(f.proc(pid+1)+"/status", fmt.Sprintf("PPid:\t%d\n", u.pid))
		f.write(f.proc(pid+3)+"/status", "PPid:\t1\n")
	}
	// Same basename in another directory and another unit running the
	// real engine must never satisfy the child requirement.
	f.link(f.path("/opt/other/sing-box"), f.proc(pid+1)+"/exe")
	f.link("socket:[811]", f.proc(pid+1)+"/fd/4")
	f.link(f.path("/usr/lib/ara/sing-box"), f.proc(pid+3)+"/exe")
	f.link("socket:[812]", f.proc(pid+3)+"/fd/5")

	for fd := 3; fd <= 6; fd++ {
		f.link(fmt.Sprintf("socket:[%d]", pid*10+fd), child+"/fd/"+strconv.Itoa(fd))
	}
	f.link("socket:[813]", main+"/fd/9")
	f.write(main+"/net/tcp", u.tcp+fmt.Sprintf(
		"1: 0100007F:76EB 00000000:0000 0A 0 0 0 0 0 %d\n"+
			"2: 0100007F:76EC 00000000:0000 0A 0 0 0 0 0 %d\n"+
			"3: 0100007F:76ED 00000000:0000 0A 0 0 0 0 0 811\n"+
			"4: 0100007F:76EE 00000000:0000 0A 0 0 0 0 0 812\n", pid*10+3, pid*10+4))
	f.write(main+"/net/tcp6", "5: 00000000000000000000000000000000:9C40 00000000000000000000000000000000:0000 0A 0 0 0 0 0 813\n")
	// The second UDP endpoint is an outbound flow, not a required listener.
	f.write(main+"/net/udp", u.udp+fmt.Sprintf(
		"2: 0100007F:9C40 00000000:0000 07 0 0 0 0 0 %d\n"+
			"3: 00000000:%04X 00000000:0000 07 0 0 0 0 0 %d\n", pid*10+5, 40001+pid, pid*10+6))
	return child
}

func TestEdgeGatewaySocketOwnership(t *testing.T) {
	for _, tasks := range []bool{false, true} {
		t.Run(fmt.Sprintf("threadChildren=%v", tasks), func(t *testing.T) {
			f := setup(t)
			u := f.add("ara-live-edge.service", "/usr/bin/ara-edge", true)
			child := addGateway(f, u, tasks, true)
			plan, err := f.discover([]string{"ara-edge"}, false, false)
			if err != nil || len(plan.Units) != 1 || len(plan.Units[0].Listeners) != 6 {
				t.Fatalf("want 3 parent and 3 child sockets: %+v, %v", plan, err)
			}
			want := plan.Units[0].Listeners
			for _, key := range want {
				if _, err := hex.DecodeString(key); err != nil || len(key) != 64 {
					t.Fatal("listener snapshot must contain only hashes")
				}
			}
			for _, fd := range []string{"3", "4", "5"} {
				// The very same endpoint in another process is not enough.
				if err := os.Rename(child+"/fd/"+fd, f.proc(u.pid)+"/fd/"+fd); err != nil {
					t.Fatal(err)
				}
				have, err := f.listeners(u.pid)
				if err != nil || containsListeners(have, want) {
					t.Fatalf("lost gateway socket fd %s, err=%v", fd, err)
				}
				if err := os.Rename(f.proc(u.pid)+"/fd/"+fd, child+"/fd/"+fd); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Rename(child+"/fd", child+"/missing"); err != nil {
				t.Fatal(err)
			}
			if _, err := f.discover([]string{"ara-edge"}, false, false); err == nil {
				t.Fatal("ignored inaccessible gateway descriptors")
			}
		})
	}
}

func TestEdgeWaitsForStableGateway(t *testing.T) {
	f := setup(t)
	f.timeout = time.Second
	u := f.add("ara-edge.service", "/usr/bin/ara-edge", true)
	addGateway(f, u, true, true)
	plan, err := f.discover([]string{"ara-edge"}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	oldPID := u.pid
	polls := 0
	var child string
	f.run = func(prog string, args ...string) (string, error) {
		if prog == ctl && args[0] == "show" && u.pid != oldPID {
			polls++
			switch polls {
			case 4:
				child = addGateway(f, u, true, false)
			case 6:
				if err := os.Rename(child+"/fd/5", child+"/off"); err != nil {
					t.Fatal(err)
				}
			case 7:
				if err := os.Rename(child+"/off", child+"/fd/5"); err != nil {
					t.Fatal(err)
				}
			}
		}
		return f.command(prog, args...)
	}
	if err := f.apply(plan, nil); err != nil || polls < 9 {
		t.Fatalf("expected 3 consecutive ready polls after gateway recovered: polls=%d err=%v", polls, err)
	}
	if err := f.apply(plan, nil); err != nil || len(f.restarts) != 1 {
		t.Fatalf("recovery restarted a healthy gateway: %v, %v", f.restarts, err)
	}
}

func TestMissingGatewayFailsRestartAndRecovery(t *testing.T) {
	f := setup(t)
	u := f.add("ara-edge.service", "/usr/bin/ara-edge", true)
	addGateway(f, u, true, true)
	plan, err := f.discover([]string{"ara-edge"}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	var phases []string
	for range 2 {
		err := f.apply(plan, func(name, phase string) error {
			phases = append(phases, phase)
			return nil
		})
		if err == nil {
			t.Fatal("Edge alone was considered ready without its former gateway")
		}
	}
	if len(f.restarts) != 1 || !slices.Equal(phases, []string{"intent", "failed"}) {
		t.Fatalf("unexpected restarts or journal phases: %v %v", f.restarts, phases)
	}
}

func TestChildSocketsOnlyForEdge(t *testing.T) {
	f := setup(t)
	u := f.add("ara-control.service", "/usr/bin/ara-control", false)
	addGateway(f, u, true, false)
	if got, err := f.listeners(u.pid); err != nil || len(got) != 3 {
		t.Fatalf("control should preserve only its own sockets: %v, %v", got, err)
	}
}
