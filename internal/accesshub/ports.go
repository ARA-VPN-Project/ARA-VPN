package accesshub

import (
	"aravpn/internal/portguard"
	"fmt"
	"maps"
)

// Assignments are stable across removals. Never silently move a listener
// because a new route was inserted or the TLS list was reordered.
func AssignPorts(base int, tls []int, previous map[int]int) (map[int]int, error) {
	pairs := maps.Clone(previous)
	if pairs == nil {
		pairs = map[int]int{}
	}
	used := map[int]bool{}
	for p, start := range pairs {
		if p < 1 || p > 65535 || start < base || start > 65534 || start >= base+2*len(pairs) || (start-base)%2 != 0 || used[start] {
			return nil, fmt.Errorf("PORT_CONFLICT: неверный реестр портов / invalid gateway port registry")
		}
		used[start] = true
	}
	for _, p := range tls {
		if _, ok := pairs[p]; ok {
			continue
		}
		next := base + 2*len(pairs)
		if next > 65534 {
			return nil, fmt.Errorf("PORT_CONFLICT: для этого числа входов диапазон выходит за пределы 65535. Уменьшите начальный порт. / Choose a lower base port to stay within 65535.")
		}
		pairs[p] = next
	}
	return pairs, nil
}

// CheckPorts compares only listeners on this Edge. TLS/VLESS, WS and Trojan
// share one TCP service. Hysteria2 uses UDP on the same numeric port.
func CheckPorts(opt Settings, st Status, pairs map[int]int, extra portguard.Set) (portguard.Set, error) {
	var all, desired portguard.Set
	for _, p := range st.TLS {
		all = append(all, portguard.Binding{Port: p, Use: portguard.Access})
	}
	all = append(all, extra...)
	for _, p := range st.TLS {
		add := func(n int, udp bool, use portguard.Use) error {
			b := portguard.Binding{Host: st.BindIPs[p], Port: n, UDP: udp, Use: use}
			if err := all.Add(b); err != nil {
				return err
			}
			desired = append(desired, b)
			return nil
		}
		if opt.Reality {
			if err := add(pairs[p], false, portguard.Reality); err != nil {
				return nil, err
			}
		}
		if opt.AnyTLS {
			if err := add(pairs[p]+1, false, portguard.AnyTLS); err != nil {
				return nil, err
			}
		}
		if opt.Hysteria2 {
			if err := add(p, true, portguard.Hysteria); err != nil {
				return nil, err
			}
		}
	}
	return desired, nil
}

func (st Status) ActivePorts() portguard.Set {
	var ports portguard.Set
	for _, p := range st.TLS {
		if v := st.Reality[p]; v > 0 {
			ports = append(ports, portguard.Binding{Host: st.BindIPs[p], Port: v, Use: portguard.Reality})
		}
		if v := st.AnyTLS[p]; v > 0 {
			ports = append(ports, portguard.Binding{Host: st.BindIPs[p], Port: v, Use: portguard.AnyTLS})
		}
		if st.Hysteria[p] {
			ports = append(ports, portguard.Binding{Host: st.BindIPs[p], Port: p, UDP: true, Use: portguard.Hysteria})
		}
	}
	return ports
}
