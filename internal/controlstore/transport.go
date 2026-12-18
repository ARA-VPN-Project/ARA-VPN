// Transport profiles and their protected credentials (schema v3,
// docs/TRANSPORT_PROFILES.md). The profile row carries the typed protocol/
// transport/security fields plus a credential REFERENCE; the secret itself
// lives in the secrets table of the same 0700-state SQLite store, is never
// returned by list/GET endpoints, never logged and never rendered into
// profile JSON. Migration from v1 is additive: existing links keep
// working (tcp = the legacy VLESS+TLS transit); udp links without an
// explicit hysteria2 profile are left untouched but refuse to render
// until the operator defines one — no silent credential guessing.
package controlstore

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"time"

	"aravpn/core/transportprofile"
)

// TransportProfile is the stored row; validation is delegated to the
// core typed model so the store can never persist a combination the
// renderer would refuse.
type TransportProfile = transportprofile.Profile

const transportColumns = `(
			id TEXT PRIMARY KEY,
			node_id TEXT NOT NULL REFERENCES nodes(id),
			role TEXT NOT NULL CHECK (role IN ('ingress','transit')),
			protocol TEXT NOT NULL CHECK (protocol IN ('vless','trojan','hysteria2','anytls')),
			transport TEXT NOT NULL CHECK (transport IN ('tcp','udp')),
			security TEXT NOT NULL CHECK (security IN ('tls','reality')),
			tls_json TEXT NOT NULL,
			credential_ref TEXT NOT NULL,
			created_at TEXT NOT NULL,
			revoked_at TEXT,
   stream TEXT NOT NULL DEFAULT '',
   ws_path TEXT NOT NULL DEFAULT '',
   grpc_service TEXT NOT NULL DEFAULT '')`

func (s *Store) migrateTransport() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS transport_profiles ` + transportColumns,
		`CREATE TABLE IF NOT EXISTS secrets (
			ref TEXT PRIMARY KEY,
			value TEXT NOT NULL,
			created_at TEXT NOT NULL,
			updated_at TEXT)`,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("migrate transport: %w", err)
		}
	}
	// All three fields default to the legacy raw stream. Tolerate a
	// concurrent opener adding the same column, but no other DDL error.
	for _, col := range []string{"stream", "ws_path", "grpc_service"} {
		var exists int
		if err := s.db.QueryRow("SELECT COUNT(*) FROM pragma_table_info('transport_profiles') WHERE name=?", col).Scan(&exists); err != nil {
			return err
		}
		if exists != 0 {
			continue
		}
		if _, err := s.db.Exec("ALTER TABLE transport_profiles ADD COLUMN " + col + " TEXT NOT NULL DEFAULT ''"); err != nil && !strings.Contains(err.Error(), "duplicate column name") {
			return fmt.Errorf("migrate transport %s: %w", col, err)
		}
	}
	// schema_version bump after the additive migration; idempotent
	if _, err := s.db.Exec(`INSERT INTO schema_meta(key,value) VALUES ('schema_version','3')
		ON CONFLICT(key) DO UPDATE SET value='3' WHERE CAST(value AS INTEGER)<3`); err != nil {
		return err
	}
	return nil
}

// InsertTransportProfile stores an ALREADY-validated profile with a fixed
// id (the plan executor path: the plan was hashed with this exact id).
// Idempotent on the same id+content; a conflicting row is an error.
func (s *Store) InsertTransportProfile(p *TransportProfile, now time.Time) error {
	if p == nil || p.ID == "" {
		return fmt.Errorf("VALIDATION_FAILED: profile and id are required")
	}
	if err := p.Validate(); err != nil {
		return err
	}
	if p.CredentialRef == "" {
		p.CredentialRef = TransitSecretRef(p.ID)
	}
	tlsJSON, err := json.Marshal(p.TLS)
	if err != nil {
		return err
	}
	if err = s.ensureAnyTLS(p.Protocol); err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO transport_profiles(id, node_id, role, protocol, transport, security, tls_json, stream, ws_path, grpc_service, credential_ref, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO NOTHING`,
		p.ID, p.NodeID, string(p.Role), string(p.Protocol), string(p.Transport), string(p.Security),
		string(tlsJSON), p.Stream, p.WSPath, p.GRPCService, p.CredentialRef, now.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	cur, err := s.GetTransportProfile(p.ID)
	if err != nil {
		return err
	}
	if cur.Protocol != p.Protocol || cur.Security != p.Security || cur.NodeID != p.NodeID || cur.Transport != p.Transport || cur.StreamOptions != p.StreamOptions || !reflect.DeepEqual(cur.TLS, p.TLS) || cur.Role != p.Role || cur.CredentialRef != p.CredentialRef || cur.RevokedAt != nil {
		return fmt.Errorf("CONFLICT: transport profile %s exists with different content", p.ID)
	}
	return nil
}

// AddTransportProfileWithID stores an already-validated profile keeping
// the caller's stable id (declarative topology: doc ref → stable id).
func (s *Store) AddTransportProfileWithID(p *TransportProfile, now time.Time) (*TransportProfile, error) {
	if p == nil || p.ID == "" {
		return nil, fmt.Errorf("VALIDATION_FAILED: profile id is required")
	}
	p.CredentialRef = TransitSecretRef(p.ID)
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if p.Role != transportprofile.RoleTransit {
		return nil, fmt.Errorf("VALIDATION_FAILED: control store accepts transit profiles only (got %s)", p.Role)
	}
	var nodeExists int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM nodes WHERE id=? AND revoked_at IS NULL`, p.NodeID).Scan(&nodeExists); err != nil {
		return nil, err
	}
	if nodeExists == 0 {
		return nil, fmt.Errorf("VALIDATION_FAILED: unknown or revoked node %q", p.NodeID)
	}
	tlsJSON, err := json.Marshal(p.TLS)
	if err != nil {
		return nil, err
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	if err = s.ensureAnyTLS(p.Protocol); err != nil {
		return nil, err
	}
	_, err = s.db.Exec(`INSERT INTO transport_profiles(id, node_id, role, protocol, transport, security, tls_json, stream, ws_path, grpc_service, credential_ref, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`,
		p.ID, p.NodeID, string(p.Role), string(p.Protocol), string(p.Transport), string(p.Security),
		string(tlsJSON), p.Stream, p.WSPath, p.GRPCService, p.CredentialRef, p.CreatedAt.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	return s.GetTransportProfile(p.ID)
}

// NodeExists reports whether an active node with this id exists.
func (s *Store) NodeExists(id string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM nodes WHERE id=? AND revoked_at IS NULL`, id).Scan(&n)
	return n > 0, err
}

const transitSecretPrefix = "arasec://transit/"

// TransitSecretRef is the credential reference for a transit profile.
func TransitSecretRef(profileID string) string { return transitSecretPrefix + profileID }

// AddTransportProfile validates and stores one profile. The credential
// reference is derived from the profile id; the secret value is set
// separately via SetTransitSecret.
func (s *Store) AddTransportProfile(p *TransportProfile) (*TransportProfile, error) {
	if p == nil {
		return nil, fmt.Errorf("VALIDATION_FAILED: profile is required")
	}
	id, err := randomID("tp")
	if err != nil {
		return nil, err
	}
	p.ID = id
	p.CredentialRef = TransitSecretRef(p.ID)
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if p.Role != transportprofile.RoleTransit {
		// the control store manages exit-side transit profiles; client
		// ingress profiles live in the client profile store
		return nil, fmt.Errorf("VALIDATION_FAILED: control store accepts transit profiles only (got %s)", p.Role)
	}
	var nodeExists int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM nodes WHERE id=? AND revoked_at IS NULL`, p.NodeID).Scan(&nodeExists); err != nil {
		return nil, err
	}
	if nodeExists == 0 {
		return nil, fmt.Errorf("VALIDATION_FAILED: unknown or revoked node %q", p.NodeID)
	}
	tlsJSON, err := json.Marshal(p.TLS)
	if err != nil {
		return nil, err
	}
	if err = s.ensureAnyTLS(p.Protocol); err != nil {
		return nil, err
	}
	_, err = s.db.Exec(`INSERT INTO transport_profiles(id, node_id, role, protocol, transport, security, tls_json, stream, ws_path, grpc_service, credential_ref, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.ID, p.NodeID, string(p.Role), string(p.Protocol), string(p.Transport), string(p.Security),
		string(tlsJSON), p.Stream, p.WSPath, p.GRPCService, p.CredentialRef, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	return p, nil
}

const transportProfileSelect = `SELECT id, node_id, role, protocol, transport, security, tls_json, stream, ws_path, grpc_service, credential_ref, created_at, COALESCE(revoked_at,'')
		FROM transport_profiles`

// GetTransportProfile loads one active (or revoked) profile.
func (s *Store) GetTransportProfile(id string) (*TransportProfile, error) {
	row := s.db.QueryRow(transportProfileSelect+` WHERE id=?`, id)
	return scanTransportProfile(row.Scan)
}

// ListTransportProfiles returns profiles, optionally filtered by node.
func (s *Store) ListTransportProfiles(nodeID string) ([]TransportProfile, error) {
	q := transportProfileSelect
	args := []any{}
	if nodeID != "" {
		q += ` WHERE node_id=?`
		args = append(args, nodeID)
	}
	q += ` ORDER BY created_at`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TransportProfile
	for rows.Next() {
		p, err := scanTransportProfile(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

func scanTransportProfile(scan func(dest ...any) error) (*TransportProfile, error) {
	var p TransportProfile
	var role, protocol, transport, security, tlsJSON, created, revoked string
	if err := scan(&p.ID, &p.NodeID, &role, &protocol, &transport, &security, &tlsJSON, &p.Stream, &p.WSPath, &p.GRPCService, &p.CredentialRef, &created, &revoked); err != nil {
		return nil, err
	}
	p.Role = transportprofile.Role(role)
	p.Protocol = transportprofile.Protocol(protocol)
	p.Transport = transportprofile.Transport(transport)
	p.Security = transportprofile.Security(security)
	if tlsJSON != "" && tlsJSON != "null" {
		p.TLS = &transportprofile.TLS{}
		if err := json.Unmarshal([]byte(tlsJSON), p.TLS); err != nil {
			return nil, fmt.Errorf("transport profile %s: tls_json: %w", p.ID, err)
		}
	}
	p.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	if revoked != "" {
		t, _ := time.Parse(time.RFC3339Nano, revoked)
		p.RevokedAt = &t
	}
	return &p, nil
}

// RevokeTransportProfile soft-revokes the profile. Links referencing it
// keep their reference but fail validation on use (revoked profile),
// which is the honest state: nothing is silently re-pointed.
func (s *Store) RevokeTransportProfile(id string) error {
	res, err := s.db.Exec(`UPDATE transport_profiles SET revoked_at=? WHERE id=? AND revoked_at IS NULL`,
		time.Now().UTC().Format(time.RFC3339Nano), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("VALIDATION_FAILED: transport profile %q not found or already revoked", id)
	}
	return nil
}

// SetTransitSecret stores the credential value for a transit profile
// reference. The profile row itself may not exist yet: secrets are staged
// at PLAN time while the profile row is created at APPLY time; the
// executor's Check verifies the staged secret before inserting the
// profile. The value is stored as given (rotation replaces it).
func (s *Store) SetTransitSecret(profileID, value string) error {
	if profileID == "" || value == "" {
		return fmt.Errorf("VALIDATION_FAILED: profile id and value are required")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.Exec(`INSERT INTO secrets(ref, value, created_at, updated_at) VALUES (?,?,?,?)
		ON CONFLICT(ref) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		TransitSecretRef(profileID), value, now, now)
	return err
}

// TransitSecret resolves the credential reference. Callers keep the value
// in memory only and render it exclusively into 0600 engine configs.
func (s *Store) TransitSecret(profileID string) (string, error) {
	var value string
	err := s.db.QueryRow(`SELECT value FROM secrets WHERE ref=?`, TransitSecretRef(profileID)).Scan(&value)
	if err != nil {
		return "", fmt.Errorf("VALIDATION_FAILED: no credential stored for profile %s", profileID)
	}
	return value, nil
}

// DeleteTransitSecret removes the credential (used when a profile is
// deleted in tests or rotated out).
func (s *Store) DeleteTransitSecret(profileID string) error {
	_, err := s.db.Exec(`DELETE FROM secrets WHERE ref IN (?,?)`, TransitSecretRef(profileID), realityPrivatePrefix+profileID)
	return err
}

// SchemaVersion returns the stored schema version (0 = absent).
func (s *Store) SchemaVersion() (int, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM schema_meta WHERE key='schema_version'`).Scan(&v)
	if err != nil {
		return 0, err
	}
	var n int
	if _, err := fmt.Sscanf(v, "%d", &n); err != nil {
		return 0, err
	}
	return n, nil
}

// RevokeUnusedTransportProfile prevents rollback of profile creation from
// silently revoking the transport of a newer active link.
func (s *Store) RevokeUnusedTransportProfile(id string) error {
	_, err := s.db.Exec(`UPDATE transport_profiles SET revoked_at=?
        WHERE id=? AND revoked_at IS NULL
        AND NOT EXISTS(SELECT 1 FROM links WHERE profile_id=? AND revoked_at IS NULL)
 AND NOT EXISTS(SELECT 1 FROM links l JOIN link_transport_options o ON l.id=o.link_id JOIN json_each(o.profiles_json) p WHERE l.revoked_at IS NULL AND p.value=?)`, time.Now().UTC().Format(time.RFC3339Nano), id, id, id)
	if err != nil {
		return err
	}
	p, err := s.GetTransportProfile(id)
	if err != nil {
		return err
	}
	if p.RevokedAt == nil {
		return fmt.Errorf("CONFLICT: profile still in use / профиль ещё используется")
	}
	return nil
}

const realityPrivatePrefix = "arasec://reality/"

// StageRealitySecrets creates both entries together before the plan is
// persisted. Neither call path can overwrite an existing identity.
func (s *Store) StageRealitySecrets(p *TransportProfile, uuid, private string) error {
	if p == nil || p.Security != transportprofile.SecurityREALITY || p.Role != transportprofile.RoleTransit || uuid == "" {
		return fmt.Errorf("VALIDATION_FAILED: invalid REALITY transit / неверный транзит REALITY")
	}
	if err := p.Validate(); err != nil {
		return err
	}
	if err := p.TLS.VerifyRealityKey(private); err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.Exec(`INSERT INTO secrets(ref,value,created_at) VALUES (?,?,?), (?,?,?)`,
		TransitSecretRef(p.ID), uuid, now, realityPrivatePrefix+p.ID, private, now)
	return err
}

// RealityPrivateKey is used only for plan validation and the protected exit
// configuration. The profile, CLI and HTTP responses contain no private key.
func (s *Store) RealityPrivateKey(p *TransportProfile) (string, error) {
	var key string
	if p == nil || p.TLS == nil || p.Security != transportprofile.SecurityREALITY || p.Role != transportprofile.RoleTransit || p.RevokedAt != nil {
		return "", fmt.Errorf("VALIDATION_FAILED: invalid REALITY profile / неверный профиль REALITY")
	}
	if err := s.db.QueryRow("SELECT value FROM secrets WHERE ref=?", realityPrivatePrefix+p.ID).Scan(&key); err != nil {
		return "", fmt.Errorf("VALIDATION_FAILED: REALITY key unavailable / ключ REALITY недоступен")
	}
	if err := p.TLS.VerifyRealityKey(key); err != nil {
		return "", err
	}
	return key, nil
}
