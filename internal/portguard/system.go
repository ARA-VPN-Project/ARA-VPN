package portguard

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
)

// Linux read-only preflight. Never bind a probe socket or connect to a peer.
// The final bind remains authoritative if procfs is hidden or the OS changes
// after validation. A replacing gateway releases its own active sockets.
func CheckSystem(want, replacing Set) error {
	if runtime.GOOS != "linux" || len(want) == 0 {
		return nil
	}
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		f, err := os.Open("/proc/net/" + name)
		if err != nil {
			continue
		}
		err = checkTable(f, strings.HasPrefix(name, "udp"), want, replacing)
		f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
func checkTable(r io.Reader, udp bool, want, replacing Set) error {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 || (!udp && fields[3] != "0A") || (udp && fields[3] != "07") {
			continue
		}
		host, port, ok := strings.Cut(fields[1], ":")
		if !ok {
			continue
		}
		p, err := strconv.ParseUint(port, 16, 16)
		if err != nil {
			continue
		}
		raw, err := hex.DecodeString(host)
		if err != nil || len(raw) != 4 && len(raw) != 16 {
			continue
		}
		for i := 0; i < len(raw); i += 4 {
			binary.BigEndian.PutUint32(raw[i:], binary.NativeEndian.Uint32(raw[i:]))
		}
		ip, _ := netip.AddrFromSlice(raw)
		bound := Binding{Host: ip.Unmap().String(), Port: int(p), UDP: udp, Use: Other}
		self := false
		for _, b := range replacing {
			if bound.Overlaps(b) {
				self = true
				break
			}
		}
		if self {
			continue
		}
		for _, b := range want {
			if bound.Overlaps(b) {
				return Conflict(b.Port, b.UDP, Other, b.Use)
			}
		}
	}
	return nil
}
