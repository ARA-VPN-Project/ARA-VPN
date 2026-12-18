package transportprofile

import (
	"path"
	"regexp"
)

// StreamOptions is application framing inside a verified TLS connection.
// Empty is the legacy raw stream. Network transport remains tcp or udp.
type StreamOptions struct {
	Stream      string `json:"stream,omitempty"`
	WSPath      string `json:"ws_path,omitempty"`
	GRPCService string `json:"grpc_service,omitempty"`
}

var (
	wsPathPattern      = regexp.MustCompile(`^/[a-zA-Z0-9._~/-]*$`)
	grpcServicePattern = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z_][a-zA-Z0-9_]*)*$`)
)

// Validate and normalize before staging a plan. Repeated validation must be
// idempotent since accepting the plan and rendering the pair re-check it.
func (p *Profile) validateStream() error {
	if p.Transport != TransportTCP && p.StreamOptions != (StreamOptions{}) {
		return invalid("stream options require TCP / параметры потока требуют TCP")
	}
	if p.Protocol == ProtocolAnyTLS && p.Stream != "" && p.Stream != "tcp" {
		return invalid("AnyTLS requires raw TCP / AnyTLS требует обычный TCP")
	}
	if p.Stream != "ws" && p.WSPath != "" {
		return invalid("ws_path requires WebSocket / ws_path требует WebSocket")
	}
	if p.Stream != "grpc" && p.GRPCService != "" {
		return invalid("grpc_service requires gRPC / grpc_service требует gRPC")
	}
	var alpn string
	switch p.Stream {
	case "", "tcp":
		p.Stream = ""
		return nil
	case "ws":
		if p.WSPath == "" {
			p.WSPath = "/ara"
			if p.Role == RoleIngress {
				p.WSPath = "/ara/ws"
			}
		}
		if len(p.WSPath) > 128 || !wsPathPattern.MatchString(p.WSPath) || path.Clean(p.WSPath) != p.WSPath {
			return invalid("invalid WebSocket path / некорректный путь WebSocket")
		}
		alpn = "http/1.1"
	case "grpc":
		if p.Role != RoleTransit {
			return &UnsupportedError{What: "gRPC is for transit only / gRPC доступен только между узлами"}
		}
		if p.GRPCService == "" {
			p.GRPCService = "ara.Transit"
		}
		if len(p.GRPCService) > 128 || !grpcServicePattern.MatchString(p.GRPCService) {
			return invalid("invalid gRPC service name / некорректное имя сервиса gRPC")
		}
		alpn = "h2"
	default:
		return invalid("expected tcp, ws or grpc / выберите tcp, ws или grpc")
	}
	if len(p.TLS.ALPN) > 0 && (len(p.TLS.ALPN) != 1 || p.TLS.ALPN[0] != alpn) {
		return invalid("stream requires ALPN / потоку нужен ALPN %s", alpn)
	}
	return nil
}

// Both ends must use identical framing and TLS negotiation. sing-box
// implements plain TCP by omitting transport, not {"type":"tcp"}.
func (p *Profile) renderStream(endpoint map[string]any) {
	switch p.Stream {
	case "ws":
		endpoint["transport"] = map[string]any{"type": "ws", "path": p.WSPath}
		endpoint["tls"].(map[string]any)["alpn"] = []string{"http/1.1"}
	case "grpc":
		endpoint["transport"] = map[string]any{"type": "grpc", "service_name": p.GRPCService}
		endpoint["tls"].(map[string]any)["alpn"] = []string{"h2"}
	}
}
