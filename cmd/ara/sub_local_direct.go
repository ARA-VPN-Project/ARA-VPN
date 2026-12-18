package main

import (
	"net"
	"os"
	"strconv"

	"aravpn/internal/controlstore"
	"aravpn/internal/service"
)

type directPortWarning struct {
	Code           string `json:"code"`
	Seq            int    `json:"seq"`
	RoutePort      int    `json:"route_port"`
	ConfiguredPort int    `json:"configured_port"`
}

// Old create commands could persist the policy port for a direct grant.
// Never rewrite it here: the port is part of the grant's budget identity.
func localDirectWarnings(svc *service.Service, sub *controlstore.Subscription, profiles []controlstore.SubscriptionProfile) []directPortWarning {
	edge := os.Getenv("ARA_LOCAL_SUB_EDGE")
	if edge == "" || sub.TransferredTo != "" || sub.OwnerPanel != svc.PanelID() {
		return nil
	}
	addr, _, err := controlstore.LocalIngressRoutes(svc.State.ControlDB(), edge)
	if err != nil || addr == "" {
		return nil
	}
	var out []directPortWarning
	port := localRUPort()
	for _, p := range profiles {
		if p.Kind != "direct" || p.NodeID != edge || p.IngressAddr != addr || p.SourcePanel != "" && p.SourcePanel != sub.OwnerPanel {
			continue
		}
		if port == 0 || p.RoutePort != port {
			out = append(out, directPortWarning{"LOCAL_DIRECT_PORT_MISMATCH", p.Seq, p.RoutePort, port})
		}
	}
	return out
}

func profileRouteAddress(p controlstore.SubscriptionProfile) string {
	if host, _, err := net.SplitHostPort(p.IngressAddr); err == nil && p.RoutePort > 0 {
		return net.JoinHostPort(host, strconv.Itoa(p.RoutePort))
	}
	return p.IngressAddr
}
