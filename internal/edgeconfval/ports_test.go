package edgeconfval

import (
	"strings"
	"testing"
)

func TestPortGuardEdgeBindings(t *testing.T) {
	for _, row := range []string{
		`{"access_listen":"0.0.0.0:443","socks_listen":"127.0.0.1:443"}`,
		`{"access_listen":"[::]:443","routes":[{"listen":"[::1]:443"}]}`,
		`{"routes":[{"listen":"127.0.0.1:3111"},{"listen":":3111"}]}`,
		`{"access_listen":":1171","exits":[{"socks_addr":"127.0.0.1:1171"}]}`,
	} {
		if err := ValidatePorts([]byte(row)); err == nil || !strings.Contains(err.Error(), "PORT_CONFLICT") {
			t.Fatal("accepted overlapping binds")
		}
	}
	if err := ValidatePorts([]byte(`{"access_listen":"192.0.2.1:443","exits":[{"socks_addr":"203.0.113.2:443"},{"socks_addr":"127.0.0.1:1171"},{"socks_addr":"127.0.0.1:1171"}]}`)); err != nil {
		t.Fatal(err)
	}
}
