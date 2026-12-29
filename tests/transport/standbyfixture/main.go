// Command standbyfixture prepares a fresh isolated control store and real
// application transports for standby_lab.sh. Never point it at a live install.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"aravpn/core/transportprofile"
	"aravpn/internal/controlstore"
	"aravpn/internal/service"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	if os.Getenv("ARA_DISPOSABLE_BACKBONE_LAB") != "1" || len(os.Args) != 2 || !filepath.IsAbs(os.Args[1]) {
		fmt.Fprintln(os.Stderr, "use the disposable Linux test harness / используйте изолированный стенд Linux")
		os.Exit(2)
	}
	root := os.Args[1]
	check(os.Mkdir(root, 0700))
	cert, key := filepath.Join(filepath.Dir(root), "cert.pem"), filepath.Join(filepath.Dir(root), "key.pem")
	svc, err := service.New(service.StateDir{Root: root})
	check(err)
	store, err := svc.OpenControlStore()
	check(err)
	defer store.Close()
	const addr = "127.0.0.1:21101"
	_, err = store.AddNodeFull("edge", "RU", "ru", 1, addr, "edge.example")
	check(err)
	_, err = store.AddNode("exit", "NL", "foreign", 1)
	check(err)
	var ids []string
	// A failed QUIC adapter must yield to TCP before the carrier changes.
	for _, kind := range []string{"hysteria2", "vless", "trojan"} {
		in := service.TransitProfileInput{NodeID: "exit", Protocol: kind, Security: "tls", GenerateSecret: true}
		in.TLS.ServerName = "exit.example"
		in.TLS.CAPath = cert
		plan, h, e := svc.TransitPlanAddProfile(in, time.Now())
		check(e)
		done, e := svc.TransitApply(plan.ID, h)
		check(e)
		ids = append(ids, done.Summary["profile"])
	}
	l, err := store.AddLinkWithOrder("edge", "exit", "", 1, nil, controlstore.TransportOrder{ProfileIDs: ids, Auto: true})
	check(err)
	ep := transportprofile.Endpoint{Host: "192.0.2.20", Port: 20441}
	_, err = svc.TransitStageAlternatives(l.ID, nil, ep, "127.0.0.1", 21441, cert, key, filepath.Join(root, "staged"))
	check(err)
	var profiles []controlstore.SubscriptionProfile
	for _, port := range []int{0, 21102} {
		id := "edge"
		if port != 0 {
			id = "exit"
		}
		profiles = append(profiles, controlstore.SubscriptionProfile{Kind: "transit", NodeID: id, LabelRU: "Проверка " + id, LabelEn: "Test " + id, IngressAddr: addr, SNI: "edge.example", Protocol: "vless", Transport: "tcp", RoutePort: port})
	}
	quota := int64(500000000)
	_, _, err = store.ProvisionLocalSubscription("fixture", "test", "owner", &quota, 0, nil, profiles)
	check(err)
	out, err := json.Marshal(l)
	check(err)
	check(os.WriteFile(filepath.Join(root, "link.json"), out, 0600))
}
