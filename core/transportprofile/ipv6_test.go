package transportprofile

import (
	"testing"
)

func TestStrictTransitIPv6Peer(t *testing.T) {
	for _, bad := range []string{"192.0.2.1:443", "exit.example:8443", "[::ffff:192.0.2.1]:443", "[::ffff:c000:201]:443", "[::192.0.2.1]:443", "[::]:443", "[fe80::1%eth0]:443", "[fe80::1]:443", "[ff02::1]:443", "[2001:db8::1%zone]:443", "[2001:db8::a]:0", "[2001:db8::a]:65536", "2001:db8::a:443"} {
		if _, err := ParseIPv6Endpoint(bad); err == nil {
			t.Fatalf("invalid IPv6 peer accepted %q", bad)
		}
	}
	for _, raw := range []string{"[::1]:443", "[fd42:10:20::1]:10443", "[2001:0DB8:0000::1]:65535"} {
		if ep, err := ParseIPv6Endpoint(raw); err != nil || !ep.IPv6Only {
			t.Fatal(raw, err)
		}
	}
	ep, err := ParseIPv6Endpoint("[2001:DB8:0::2]:30443")
	if err != nil || ep.Host != "2001:db8::2" || ep.Port != 30443 {
		t.Fatal("IPv6 parse", err)
	}
	p := trojanProfile()
	cred := Credential{Password: "fixture"}
	adapter, err := RenderExitAdapter(p, ep, cred, "127.0.0.1", 31172)
	if err != nil {
		t.Fatal(err)
	}
	exit, err := RenderExitServer(p, ep, cred, "/server.crt", "/server.key")
	if err != nil {
		t.Fatal(err)
	}
	ob := adapter["outbounds"].([]map[string]any)[0]
	in := exit["inbounds"].([]map[string]any)[0]
	if ob["server"] != ep.Host || in["listen"] != ep.Host || ob["tls"].(map[string]any)["server_name"] != p.TLS.ServerName || in["tls"].(map[string]any)["server_name"] != p.TLS.ServerName {
		t.Fatal("wrong peer address or TLS name")
	}
	ep.Host = "192.0.2.1"
	if _, err = RenderExitAdapter(p, ep, cred, "127.0.0.1", 31172); err == nil {
		t.Fatal("IPv4 fallback allowed")
	}
	if _, err = RenderExitServer(p, ep, cred, "/server.crt", "/server.key"); err == nil {
		t.Fatal("IPv4 listener allowed")
	}
	if legacy, err := ParseEndpoint("192.0.2.1:443"); err != nil || legacy.IPv6Only {
		t.Fatal("legacy IPv4 broken")
	}
}
