package transportprofile

import (
	"reflect"
	"strings"
	"testing"
)

func TestBothEndsTransport(t *testing.T) {
	for _, proto := range []Protocol{ProtocolVLESS, ProtocolTrojan} {
		for _, opts := range []StreamOptions{{}, {Stream: "tcp"}, {Stream: "ws", WSPath: "/example/one"}, {Stream: "grpc", GRPCService: "example.Transit"}} {
			t.Run(string(proto)+"-"+opts.Stream, func(t *testing.T) {
				p := trojanProfile()
				p.Protocol = proto
				p.StreamOptions = opts
				cred := Credential{Password: "sample", UUID: "sample"}
				ep := Endpoint{Host: "192.0.2.1", Port: 443}
				ob, err := RenderOutbound(p, ep, cred, "out")
				if err != nil {
					t.Fatal(err)
				}
				in, err := RenderInbound(p, ep, cred, "/server.crt", "/server.key", "in")
				if err != nil {
					t.Fatal(err)
				}
				var transport map[string]any
				var alpn []string
				switch opts.Stream {
				case "ws":
					transport = map[string]any{"type": "ws", "path": opts.WSPath}
					alpn = []string{"http/1.1"}
				case "grpc":
					transport = map[string]any{"type": "grpc", "service_name": opts.GRPCService}
					alpn = []string{"h2"}
				}
				for _, side := range []map[string]any{ob, in} {
					tls := side["tls"].(map[string]any)
					if tls["enabled"] != true || tls["insecure"] != nil {
						t.Fatal("TLS not enforced")
					}
					if transport == nil {
						if side["transport"] != nil || tls["alpn"] != nil {
							t.Fatal("plain TCP framing changed")
						}
					} else if !reflect.DeepEqual(side["transport"], transport) || !reflect.DeepEqual(tls["alpn"], alpn) {
						t.Fatal("unexpected framing or ALPN")
					}
				}
				if proto == ProtocolVLESS && ob["packet_encoding"] != "" {
					t.Fatal("VLESS must use native UDP encoding")
				}
				if proto == ProtocolTrojan && ob["packet_encoding"] != nil {
					t.Fatal("unexpected Trojan encoding")
				}
			})
		}
	}
}

func TestStreamValidation(t *testing.T) {
	for _, opts := range []StreamOptions{
		{Stream: "other"}, {Stream: "grpc", WSPath: "/wrong"}, {Stream: "ws", GRPCService: "wrong"},
		{WSPath: "/wrong"}, {GRPCService: "wrong"}, {Stream: "ws", WSPath: "/a//b"}, {Stream: "ws", WSPath: "/a/../b"},
		{Stream: "ws", WSPath: "/foo?x"}, {Stream: "ws", WSPath: "no-leading-slash"}, {Stream: "ws", WSPath: "/foo\n"},
		{Stream: "ws", WSPath: "/" + strings.Repeat("x", 128)}, {Stream: "grpc", GRPCService: "a..b"},
		{Stream: "grpc", GRPCService: "/service"}, {Stream: "grpc", GRPCService: strings.Repeat("x", 129)},
	} {
		p := trojanProfile()
		p.StreamOptions = opts
		if !isValidation(p.Validate()) {
			t.Errorf("accepted %+v", opts)
		}
	}
	p := trojanProfile()
	p.Stream = "ws"
	p.TLS.ALPN = []string{"h2"}
	if !isValidation(p.Validate()) {
		t.Fatal("WebSocket with h2")
	}
	p = trojanProfile()
	p.Stream = "grpc"
	p.TLS.ALPN = []string{"http/1.1"}
	if !isValidation(p.Validate()) {
		t.Fatal("gRPC with http/1.1")
	}
	p = trojanProfile()
	p.Protocol = ProtocolHysteria2
	p.Transport = TransportUDP
	p.Stream = "ws"
	if !isValidation(p.Validate()) {
		t.Fatal("WebSocket over Hysteria2")
	}
	p = trojanProfile()
	p.Role = RoleIngress
	p.Protocol = ProtocolVLESS
	p.Stream = "grpc"
	if p.Validate() == nil {
		t.Fatal("gRPC on client ingress")
	}
	p.Stream = "ws"
	if err := p.Validate(); err != nil || p.WSPath != "/ara/ws" {
		t.Fatalf("ingress WS default: %v", err)
	}
}
