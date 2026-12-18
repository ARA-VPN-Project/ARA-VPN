package updateservice

import (
	"bufio"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// A Go process can launch its gateway from any OS thread. The Linux
// children file belongs to a thread, not to the whole process.
func (s system) edgeChildren(pid int) ([]int, error) {
	dir := filepath.Join(s.proc(pid), "task")
	threads, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	var children []int
	supported := false
	for _, thread := range threads {
		data, err := os.ReadFile(filepath.Join(dir, thread.Name(), "children"))
		if os.IsNotExist(err) {
			continue // thread exited, or kernel lacks CONFIG_PROC_CHILDREN
		}
		if err != nil {
			return nil, err
		}
		supported = true
		for _, raw := range strings.Fields(string(data)) {
			child, err := strconv.Atoi(raw)
			if err != nil || child <= 1 || child == pid {
				return nil, fmt.Errorf("invalid child PID")
			}
			children = append(children, child)
		}
	}
	if supported {
		return children, nil
	}
	// Older kernels still expose PPid in status. Do not inspect cmdline,
	// environment, or descriptors of arbitrary processes.
	procs, err := os.ReadDir(s.path("/proc"))
	if err != nil {
		return nil, err
	}
	for _, entry := range procs {
		child, err := strconv.Atoi(entry.Name())
		if err != nil || child <= 1 || child == pid {
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.proc(child), "status"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			if value, ok := strings.CutPrefix(line, "PPid:"); ok {
				if strings.TrimSpace(value) == strconv.Itoa(pid) {
					children = append(children, child)
				}
				break
			}
		}
	}
	return children, nil
}

func collectSockets(dir, owner string, owned map[string]string) error {
	fds, err := os.ReadDir(filepath.Join(dir, "fd"))
	if err != nil {
		return err
	}
	for _, fd := range fds {
		dest, err := os.Readlink(filepath.Join(dir, "fd", fd.Name()))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if id, ok := strings.CutPrefix(dest, "socket:["); ok {
			owned[strings.TrimSuffix(id, "]")] = owner
		}
	}
	return nil
}

// /proc/PID/net covers the entire network namespace, including the Edge
// gateway started by exec.Command. Only count inodes held by the service
// or its own packaged gateway. Never probe a customer socket by connecting,
// or persist process IDs, inodes or endpoint addresses in the update log.
func (s system) listeners(pid int) ([]string, error) {
	dir := s.proc(pid)
	exe, err := os.Readlink(filepath.Join(dir, "exe"))
	if err != nil {
		return nil, err
	}
	owned := make(map[string]string)
	if err := collectSockets(dir, "", owned); err != nil {
		return nil, err
	}
	const gateway = "gateway:"
	if strings.TrimSuffix(exe, " (deleted)") == s.path("/usr/bin/ara-edge") {
		children, err := s.edgeChildren(pid)
		if err != nil {
			return nil, err
		}
		for _, child := range children {
			childDir := s.proc(child)
			bin, err := os.Readlink(filepath.Join(childDir, "exe"))
			if os.IsNotExist(err) {
				continue // a short-lived config check can already be gone
			}
			if err != nil {
				return nil, err
			}
			if strings.TrimSuffix(bin, " (deleted)") == s.path("/usr/lib/ara/sing-box") {
				if err := collectSockets(childDir, gateway, owned); err != nil {
					return nil, err
				}
			}
		}
	}
	// Both TCP tables are read before UDP. Hysteria2 uses the same port
	// number as the Edge TLS listener, even inside the ephemeral range.
	tcpPorts := make(map[string]bool)
	var found, dynamicUDP []string
	low, high := 32768, 60999
	if r, err := os.ReadFile(s.path("/proc/sys/net/ipv4/ip_local_port_range")); err == nil {
		fmt.Sscan(string(r), &low, &high)
	}
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6", "unix"} {
		f, err := os.Open(filepath.Join(dir, "net", proto))
		if os.IsNotExist(err) && strings.HasSuffix(proto, "6") {
			continue
		}
		if err != nil {
			return nil, err
		}
		scan := bufio.NewScanner(f)
		for scan.Scan() {
			fields := strings.Fields(scan.Text())
			if proto == "unix" {
				if len(fields) >= 8 && fields[3] == "00010000" {
					if owner, ok := owned[fields[6]]; ok {
						found = append(found, fmt.Sprintf("%x", sha256.Sum256([]byte(owner+"unix:"+fields[7]))))
					}
				}
				continue
			}
			if len(fields) < 10 {
				continue
			}
			owner, ok := owned[fields[9]]
			if !ok {
				continue
			}
			udp := strings.HasPrefix(proto, "udp")
			if (!udp && fields[3] != "0A") || (udp && fields[3] != "07") {
				continue
			}
			key := fmt.Sprintf("%x", sha256.Sum256([]byte(owner+proto+":"+fields[1])))
			_, hexPort, _ := strings.Cut(fields[1], ":")
			if !udp && owner == "" {
				tcpPorts[hexPort] = true
			}
			if udp && !(owner == gateway && tcpPorts[hexPort]) {
				port, err := strconv.ParseInt(hexPort, 16, 32)
				if err == nil && int(port) >= low && int(port) <= high {
					dynamicUDP = append(dynamicUDP, key)
					continue
				}
			}
			found = append(found, key)
		}
		f.Close()
		if err := scan.Err(); err != nil {
			return nil, err
		}
	}
	// UDP-only servers may explicitly bind in the ephemeral range. On mixed
	// listeners, outgoing unconnected UDP flows in that range are transient.
	if len(found) == 0 {
		found = dynamicUDP
	}
	slices.Sort(found)
	return slices.Compact(found), nil
}

func containsListeners(have, want []string) bool {
	for _, key := range want {
		if !slices.Contains(have, key) {
			return false
		}
	}
	return true
}
