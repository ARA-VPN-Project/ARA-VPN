package controlstore

import (
	"slices"
	"testing"

	"aravpn/core/transportprofile"
)

func TestTransportOrderAtomicity(t *testing.T) {
	s := openWithNodes(t)
	add := func(node string, udp bool) string {
		p := trojanProfile(node)
		if udp {
			p.Protocol = transportprofile.ProtocolHysteria2
			p.Transport = transportprofile.TransportUDP
		}
		p, err := s.AddTransportProfile(p)
		if err != nil {
			t.Fatal(err)
		}
		return p.ID
	}
	a, b, c := add("foreign-a", false), add("foreign-a", true), add("exit-ru", false)
	for _, bad := range []TransportOrder{
		{ProfileIDs: []string{}}, {ProfileIDs: []string{a}, Auto: true}, {ProfileIDs: []string{a, c}},
		{ProfileIDs: []string{a, a}}, {ProfileIDs: []string{a, "unknown"}},
		{ProfileIDs: []string{a, b, c, a, b, c, a, b, c}},
	} {
		if _, err := s.AddLinkWithOrder("edge-ru", "foreign-a", "", 1, nil, bad); err == nil {
			t.Fatal("invalid transport order accepted")
		}
	}
	if ls, err := s.ListLinks(); err != nil || len(ls) != 0 {
		t.Fatal("invalid add left link", err)
	}
	order := TransportOrder{ProfileIDs: []string{a, b}, Auto: true}
	l, err := s.AddLinkWithOrder("edge-ru", "foreign-a", "", 1, nil, order)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RevokeUnusedTransportProfile(b); err == nil {
		t.Fatal("rollback revoked an alternative")
	}
	next, err := s.PlanLinkSelection(l, &b, TransportOrder{})
	if err != nil || next.Auto || next.Transport != "udp" || !slices.Equal(next.ProfileIDs, []string{b, a}) {
		t.Fatal("manual selection", err)
	}
	if _, err = s.db.Exec(`CREATE TRIGGER fail_write BEFORE UPDATE ON link_transport_options BEGIN SELECT RAISE(FAIL,'test'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err = s.ApplyLinkSelection(l, next); err == nil {
		t.Fatal("ignored write error")
	}
	actual, err := s.GetLink(l.ID)
	if err != nil || !l.SameSelection(actual) {
		t.Fatal("partial update", err)
	}
	if _, err = s.db.Exec("DROP TRIGGER fail_write"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.ApplyLinkSelection(l, next); err != nil {
		t.Fatal(err)
	}
	if actual, err := s.FindLink("edge-ru", "foreign-a"); err != nil || !next.SameSelection(actual) {
		t.Fatal("stored selection mismatch", err)
	}
	if _, err = s.ApplyLinkSelection(l, l); err == nil {
		t.Fatal("stale plan was applied")
	}
	if err = s.RevokeLink(l.ID); err != nil {
		t.Fatal(err)
	}
	if err = s.RevokeUnusedTransportProfile(b); err != nil {
		t.Fatal(err)
	}
}
