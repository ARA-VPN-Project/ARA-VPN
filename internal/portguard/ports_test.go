package portguard

import (
	"strings"
	"testing"
)

func TestPortGuardBindings(t *testing.T) {
	var p Set
	if err := p.AddTCP("127.0.0.1:28443", Access); err != nil {
		t.Fatal(err)
	}
	if err := p.AddTCP("127.0.0.2:28443", Route); err != nil {
		t.Fatal(err)
	}
	if err := p.Add(Binding{Host: "127.0.0.1", Port: 28443, UDP: true, Use: Hysteria}); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"[::]:28443", "0.0.0.0:28443", "localhost:28443", "[::ffff:127.0.0.1]:28443"} {
		if err := p.AddTCP(a, Socks); err == nil || !strings.Contains(err.Error(), "PORT_CONFLICT: Порт 28443/TCP") {
			t.Fatalf("missing conflict: %s", a)
		}
	}
	if err := p.Adapter("203.0.113.1:28443"); err != nil {
		t.Fatal("remote socket reserved locally")
	}
	if err := p.Adapter("127.0.0.1:28443"); err == nil {
		t.Fatal("loopback adapter overlaps listener")
	}
	for i := 0; i < 2; i++ {
		if err := p.Adapter("127.0.0.1:1171"); err != nil {
			t.Fatal(err)
		}
	}
}
func TestPortGuardSystemListenerAndSelfUpdate(t *testing.T) {
	for _, tc := range []struct {
		udp          bool
		status, addr string
	}{
		{false, "0A", "0100007F"}, {true, "07", "00000000"}, {false, "0A", "00000000000000000000000000000000"},
	} {
		row := " 1: " + tc.addr + ":01BB 00000000:0000 " + tc.status + "\n"
		want := Set{{Host: "127.0.0.1", Port: 443, UDP: tc.udp, Use: Reality}}
		if err := checkTable(strings.NewReader(row), tc.udp, want, nil); err == nil {
			t.Fatal("Linux listener not detected")
		}
		if err := checkTable(strings.NewReader(row), tc.udp, want, want); err != nil {
			t.Fatal("self-update rejected")
		}
		want[0].UDP = !tc.udp
		if err := checkTable(strings.NewReader(row), tc.udp, want, nil); err != nil {
			t.Fatal("cross-protocol collision")
		}
	}
	if err := checkTable(strings.NewReader("1: 0100007F:01BB 0100007F:0010 01"), false, Set{{Port: 443}}, nil); err != nil {
		t.Fatal("an outbound connection counted as listener")
	}
}
