package controlstore

import "testing"

func TestProfileTransportMigratesSharedBudget(t *testing.T) {
	st, id := openQuotaStore(t)
	n := int64(100)
	p := SubscriptionProfile{Kind: "direct", NodeID: "example", IngressAddr: "edge.example:443", Protocol: "vless", LabelRU: "Тест", LabelEn: "Test", LimitBytes: &n}
	if err := st.SetOwnedSubscriptionProfiles(id, "owner", []SubscriptionProfile{p}); err != nil {
		t.Fatal(err)
	}
	// Old installations have rows with quota columns and no transport.
	if _, err := st.db.Exec("ALTER TABLE subscription_profiles DROP COLUMN transport"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec("ALTER TABLE subscription_profiles DROP COLUMN protocols"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := st.migrateSubscriptionActivity(); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.ListSubscriptionProfiles(id)
	if err != nil || len(got) != 1 || got[0].Transport != "tcp" || got[0].Protocols != "vless" || *got[0].LimitBytes != n {
		t.Fatal("legacy transport migration", err)
	}
	key := ProfileKey(p)
	grant, err := st.ProfileReserve("owner", id, key, "edge", "dev", "reservation-00000000000000000100", 80)
	if err != nil || grant.Granted != 80 {
		t.Fatal("initial allowance", err)
	}
	p.Transport = "both"
	p.Protocols = "mixed"
	if err := st.SetOwnedSubscriptionProfiles(id, "owner", []SubscriptionProfile{p}); err != nil {
		t.Fatal(err)
	}
	got, err = st.ListSubscriptionProfilesAll()
	if err != nil || len(got) != 1 || got[0].Transport != "both" || ProfileKey(got[0]) != key {
		t.Fatal("stored grants", err)
	}
	grant, err = st.ProfileReserve("owner", id, key, "edge", "dev", "reservation-00000000000000000200", 80)
	if err != nil || grant.Granted != 20 {
		t.Fatal("transport change reset or lost budget", err)
	}
	p.Transport = ""
	p.Protocols = ""
	if err := st.SetOwnedSubscriptionProfiles(id, "owner", []SubscriptionProfile{p}); err != nil {
		t.Fatal(err)
	}
	p.Transport = "invalid"
	if err := st.SetOwnedSubscriptionProfiles(id, "owner", []SubscriptionProfile{p}); err == nil {
		t.Fatal("invalid transport")
	}
	got, err = st.ListSubscriptionProfiles(id)
	if err != nil || len(got) != 1 || got[0].Transport != "both" || got[0].Protocols != "mixed" {
		t.Fatal("transaction not rolled back", err)
	}
}

func TestPreserveRC1Transport(t *testing.T) {
	st, id := openQuotaStore(t)
	p := SubscriptionProfile{Kind: "direct", NodeID: "example", IngressAddr: "edge.example:443", Protocol: "vless", LabelRU: "Тест", LabelEn: "Test", Transport: "all", Protocols: "mixed"}
	if err := st.SetOwnedSubscriptionProfiles(id, "owner", []SubscriptionProfile{p}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"ALTER TABLE subscription_profiles DROP COLUMN transport",
		"ALTER TABLE subscription_profiles ADD COLUMN transport TEXT NOT NULL DEFAULT 'tcp' CHECK (transport IN ('tcp','ws','both','reality','all'))",
		"UPDATE subscription_profiles SET transport='all'",
	} {
		if _, err := st.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := st.migrateSubscriptionActivity(); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := st.ListSubscriptionProfiles(id)
	if err != nil || len(rows) != 1 || rows[0].Transport != "all" || rows[0].Protocols != "mixed" || ProfileKey(rows[0]) != ProfileKey(p) {
		t.Fatal("lost prior settings", err)
	}
	p.Transport = "tcp-reality"
	if err := st.SetOwnedSubscriptionProfiles(id, "owner", []SubscriptionProfile{p}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec("UPDATE subscription_profiles SET transport='bad'"); err == nil {
		t.Fatal("transport constraint removed")
	}
}
