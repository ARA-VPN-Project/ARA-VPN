package controlstore

import "strings"

const profileTransportColumn = "TEXT NOT NULL DEFAULT 'tcp' CHECK (transport IN ('tcp','ws','both','reality','tcp-reality','all'))"

// Only RC1 has this specific CHECK. Stable 0.1.2 gets the extended column
// directly. Keep IDs, route grants, quotas and all other columns in place.
func (s *Store) extendProfileTransport() error {
	var schema string
	if err := s.db.QueryRow("SELECT sql FROM sqlite_master WHERE type='table' AND name='subscription_profiles'").Scan(&schema); err != nil {
		return err
	}
	if !strings.Contains(schema, "CHECK (transport IN ('tcp','ws','both','reality','all'))") {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		"ALTER TABLE subscription_profiles ADD COLUMN next_transport " + strings.Replace(profileTransportColumn, "(transport IN", "(next_transport IN", 1),
		"UPDATE subscription_profiles SET next_transport=transport",
		"ALTER TABLE subscription_profiles DROP COLUMN transport",
		"ALTER TABLE subscription_profiles RENAME COLUMN next_transport TO transport",
	} {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	return tx.Commit()
}
