package controlstore

import (
	"fmt"
	"strings"

	"aravpn/core/transportprofile"
)

// Existing v2/v3 profiles have a closed protocol CHECK. Only an explicit
// AnyTLS insertion needs to expand it. Reading or opening an old store never
// replaces the table. SQLite needs the standard create/copy/swap operation
// for CHECK constraints. Refuse unknown extensions rather than discarding them.
func (s *Store) ensureAnyTLS(proto transportprofile.Protocol) error {
	if proto != transportprofile.ProtocolAnyTLS {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var ddl string
	if err = tx.QueryRow("SELECT sql FROM sqlite_master WHERE type='table' AND name='transport_profiles'").Scan(&ddl); err != nil {
		return err
	}
	if strings.Contains(ddl, "'anytls'") {
		return nil
	}
	const known = "protocol IN ('vless','trojan','hysteria2')"
	var extras, columns int
	if err = tx.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE tbl_name='transport_profiles' AND type IN ('trigger','index') AND sql IS NOT NULL").Scan(&extras); err != nil {
		return err
	}
	if err = tx.QueryRow("SELECT COUNT(*) FROM pragma_table_xinfo('transport_profiles')").Scan(&columns); err != nil {
		return err
	}
	if !strings.Contains(ddl, known) || extras != 0 || columns != 13 {
		return fmt.Errorf("UNSUPPORTED_CAPABILITY: custom transport schema / нестандартная схема транспортов")
	}
	const fields = "id,node_id,role,protocol,transport,security,tls_json,credential_ref,created_at,revoked_at,stream,ws_path,grpc_service"
	for _, q := range []string{
		"PRAGMA defer_foreign_keys=ON",
		"CREATE TABLE transport_profiles_new " + transportColumns,
		"INSERT INTO transport_profiles_new(" + fields + ") SELECT " + fields + " FROM transport_profiles",
	} {
		if _, err = tx.Exec(q); err != nil {
			return err
		}
	}
	var missing int
	if err = tx.QueryRow("SELECT COUNT(*) FROM (SELECT " + fields + " FROM transport_profiles EXCEPT SELECT " + fields + " FROM transport_profiles_new)").Scan(&missing); err != nil {
		return err
	}
	if missing != 0 {
		return fmt.Errorf("CONFLICT: migration mismatch / данные при переносе различаются")
	}
	if _, err = tx.Exec("DROP TABLE transport_profiles"); err != nil {
		return err
	}
	if _, err = tx.Exec("ALTER TABLE transport_profiles_new RENAME TO transport_profiles"); err != nil {
		return err
	}
	// The deferred counter still contains temporary violations from dropping
	// the old parent table. Check actual bindings before clearing that counter.
	var broken int
	if err = tx.QueryRow("SELECT COUNT(*) FROM pragma_foreign_key_check").Scan(&broken); err != nil {
		return err
	}
	if broken != 0 {
		return fmt.Errorf("CONFLICT: broken reference / нарушена целостность ссылок")
	}
	if _, err = tx.Exec("PRAGMA defer_foreign_keys=OFF"); err != nil {
		return err
	}
	return tx.Commit()
}
