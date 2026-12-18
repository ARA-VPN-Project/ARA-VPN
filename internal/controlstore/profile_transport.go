package controlstore

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"path/filepath"
)

// ProfileTransport normalizes legacy rows and old API requests to the original
// TCP choice. "both" is an export preference, never a second route grant.
func ProfileTransport(choice string) (string, error) {
	switch choice {
	case "":
		return "tcp", nil
	case "tcp", "ws", "both", "reality", "tcp-reality", "all":
		return choice, nil
	default:
		return "", errors.New("VALIDATION_FAILED: транспорт профиля / profile transport: tcp, ws, both, reality, tcp-reality, all")
	}
}

// LocalIngressRoutes is a read-only snapshot for publication. Never trigger
// migrations from an authenticated catalog fetch or a panel status poll.
func LocalIngressRoutes(path, edge string) (string, map[string]int, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", nil, err
	}
	dsn := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_pragma=busy_timeout(1500)"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return "", nil, err
	}
	defer db.Close()
	rows, err := db.Query(`SELECT n.ingress_addr, COALESCE(r.node_id,''), COALESCE(r.port,0)
        FROM nodes n LEFT JOIN route_ports r ON n.id=r.edge_node_id
        WHERE n.id=? AND n.revoked_at IS NULL AND n.remote_panel='' AND n.role='ru'`, edge)
	if err != nil {
		return "", nil, err
	}
	defer rows.Close()
	var addr string
	routes := map[string]int{}
	for rows.Next() {
		var id string
		var port int
		if err := rows.Scan(&addr, &id, &port); err != nil {
			return "", nil, err
		}
		if id != "" && port != 0 {
			routes[id] = port
		}
	}
	return addr, routes, rows.Err()
}

// The web editor sends the original ordered catalog revision even when it
// replaces every route. Seq binds a retained row to its original endpoint.
type ProfileEdit struct {
	Revision   string `json:"revision"`
	Seq        int    `json:"seq"`
	KeepName   bool   `json:"keep_name"`
	KeepVolume bool   `json:"keep_volume"`
}

// Hash the stored data before decorating it with local UI metadata.
func ProfileRevision(rows []SubscriptionProfile) string {
	b, _ := json.Marshal(rows)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Legacy callers replace the entire list without these two fields. Match
// by the stable grant key so reordering or renaming cannot move preferences
// to another route. Removed grants are not re-created.
func priorDelivery(tx *sql.Tx, id string, next []SubscriptionProfile) (map[string]SubscriptionProfile, error) {
	rows, err := listSubscriptionProfiles(tx, id)
	if err != nil {
		return nil, err
	}
	values := make(map[string]SubscriptionProfile)
	for _, p := range rows {
		values[ProfileKey(p)] = p
	}
	var revision string
	for _, p := range next {
		if p.Edit == nil {
			continue
		}
		if revision == "" {
			revision = ProfileRevision(rows)
		}
		prev, found := values[ProfileKey(p)]
		if p.Edit.Revision != revision || p.Edit.Seq != prev.Seq ||
			!found && (p.Edit.KeepName || p.Edit.KeepVolume) {
			return nil, errors.New("CONFLICT: маршруты подписки изменились, откройте форму заново / subscription routes changed, reopen the editor")
		}
	}
	return values, nil
}
