package controlstore

import (
	"aravpn/core/transportprofile"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTransportV2ToV3(t *testing.T) {
	db := filepath.Join(t.TempDir(), "control.db")
	s, err := Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.AddNode("exit", "NL", "foreign", 2); err != nil {
		t.Fatal(err)
	}
	legacy, err := s.AddTransportProfile(trojanProfile("exit"))
	if err != nil {
		t.Fatal(err)
	}
	link, err := s.AddLink("entry", "exit", "tcp", 1, &legacy.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Recreate v2 shape in this isolated fixture and verify migration preserves bindings.
	for _, q := range []string{"ALTER TABLE transport_profiles DROP COLUMN stream", "ALTER TABLE transport_profiles DROP COLUMN ws_path", "ALTER TABLE transport_profiles DROP COLUMN grpc_service", "UPDATE schema_meta SET value='2' WHERE key='schema_version'"} {
		if _, err = s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if version, err := s.SchemaVersion(); err != nil || version < 3 {
		t.Fatal(version, err)
	}
	l, err := s.GetLink(link.ID)
	if err != nil || l.ProfileID == nil || *l.ProfileID != legacy.ID {
		t.Fatal("link changed", err)
	}
	p, err := s.GetTransportProfile(legacy.ID)
	if err != nil || p.StreamOptions != (transportprofile.StreamOptions{}) {
		t.Fatal("legacy stream changed", err)
	}
	p.Stream = "ws"
	if err = s.InsertTransportProfile(p, time.Now()); err == nil {
		t.Fatal("accepted collision with legacy id")
	}
	for i, opts := range []transportprofile.StreamOptions{{Stream: "grpc", GRPCService: "test.Transit"}, {Stream: "ws", WSPath: "/example"}} {
		p := trojanProfile("exit")
		p.StreamOptions = opts
		if i == 0 {
			p.ID = "known"
			p, err = s.AddTransportProfileWithID(p, time.Now())
		} else {
			p, err = s.AddTransportProfile(p)
		}
		if err != nil {
			t.Fatal(err)
		}
		read, err := s.GetTransportProfile(p.ID)
		if err != nil || read.StreamOptions != opts {
			t.Fatal("stream missing", err)
		}
	}
}

func TestAnyTLSExistingV2Bindings(t *testing.T) {
	db := filepath.Join(t.TempDir(), "control.db")
	legacy, err := sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	// Original 0.1.2 schema before opening the new control store.
	if _, err = legacy.Exec(`CREATE TABLE transport_profiles (
 id TEXT PRIMARY KEY, node_id TEXT NOT NULL REFERENCES nodes(id),
 role TEXT NOT NULL CHECK (role IN ('ingress','transit')),
 protocol TEXT NOT NULL CHECK (protocol IN ('vless','trojan','hysteria2')),
 transport TEXT NOT NULL CHECK (transport IN ('tcp','udp')),
 security TEXT NOT NULL CHECK (security IN ('tls','reality')),
 tls_json TEXT NOT NULL,credential_ref TEXT NOT NULL,created_at TEXT NOT NULL,revoked_at TEXT)`); err != nil {
		t.Fatal(err)
	}
	if err = legacy.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.AddNode("exit", "NL", "foreign", 2); err != nil {
		t.Fatal(err)
	}
	previous, err := store.AddTransportProfile(trojanProfile("exit"))
	if err != nil {
		t.Fatal(err)
	}
	if err = store.SetTransitSecret(previous.ID, "before"); err != nil {
		t.Fatal(err)
	}
	link, err := store.AddLink("entry", "exit", "tcp", 1, &previous.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var ddl string
	if err = store.db.QueryRow("SELECT sql FROM sqlite_master WHERE name='transport_profiles'").Scan(&ddl); err != nil || strings.Contains(ddl, "'anytls'") {
		t.Fatal("unexpected rebuild on open", err)
	}
	p := trojanProfile("exit")
	p.Protocol = transportprofile.ProtocolAnyTLS
	newProfile, err := store.AddTransportProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	if newProfile.Protocol != transportprofile.ProtocolAnyTLS {
		t.Fatal("wrong protocol")
	}
	old, err := store.GetLink(link.ID)
	if err != nil || old.ProfileID == nil || *old.ProfileID != previous.ID {
		t.Fatal("link changed", err)
	}
	got, err := store.GetTransportProfile(previous.ID)
	if err != nil || got.Protocol != transportprofile.ProtocolTrojan || got.TLS.ServerName != previous.TLS.ServerName {
		t.Fatal("profile changed", err)
	}
	if v, err := store.TransitSecret(previous.ID); err != nil || v != "before" {
		t.Fatal("old credential lost", err)
	}
	var fk int
	if err = store.db.QueryRow("PRAGMA foreign_keys").Scan(&fk); err != nil || fk != 1 {
		t.Fatal("FK checks unavailable", err)
	}
	if _, err = store.SetLinkProfile(link.ID, &newProfile.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = store.SetLinkProfile(link.ID, &previous.ID); err != nil {
		t.Fatal(err)
	}
}
