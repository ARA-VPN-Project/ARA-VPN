package controlstore

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"time"

	"aravpn/core/transportprofile"
)

// TransportOrder is scoped to one edge→exit link. A missing list retains
// single-profile compatibility. An explicit list always puts the preferred
// adapter first. No remote address, port or secret is accepted here.
type TransportOrder struct {
	ProfileIDs []string `json:"profile_ids,omitempty"`
	Auto       bool     `json:"auto,omitempty"`
}

const linkSelect = `SELECT id, edge_id, exit_id, transport, priority, profile_id, created_at, COALESCE(revoked_at,''),
 COALESCE((SELECT profiles_json FROM link_transport_options o WHERE o.link_id=links.id),''),
 COALESCE((SELECT auto FROM link_transport_options o WHERE o.link_id=links.id),0) FROM links`

func (l *Link) SameSelection(other *Link) bool {
	if l == nil || other == nil || l.ID != other.ID || l.EdgeID != other.EdgeID || l.ExitID != other.ExitID || l.Transport != other.Transport || l.Auto != other.Auto || !slices.Equal(l.ProfileIDs, other.ProfileIDs) {
		return false
	}
	if l.ProfileID == nil || other.ProfileID == nil {
		return l.ProfileID == other.ProfileID
	}
	return *l.ProfileID == *other.ProfileID
}

func validateSelection(tx *sql.Tx, l *Link) error {
	if l.RevokedAt != nil {
		return fmt.Errorf("VALIDATION_FAILED: link %s is revoked", l.ID)
	}
	ids := l.ProfileIDs
	if ids != nil {
		if len(ids) < 1 || len(ids) > 8 || l.ProfileID != nil && *l.ProfileID != ids[0] {
			return fmt.Errorf("VALIDATION_FAILED: select 1–8 profiles in preference order / выберите от 1 до 8 профилей по порядку")
		}
		var activePair int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM nodes e JOIN nodes x ON x.id=?
   WHERE e.id=? AND e.role='ru' AND x.role='foreign'
    AND e.revoked_at IS NULL AND x.revoked_at IS NULL`, l.ExitID, l.EdgeID).Scan(&activePair); err != nil {
			return err
		}
		if activePair != 1 {
			return fmt.Errorf("VALIDATION_FAILED: select active ingress and foreign exit nodes / выберите действующие входную ноду и зарубежный выход")
		}
		l.ProfileID = &ids[0]
	} else if l.ProfileID != nil {
		ids = []string{*l.ProfileID}
	}
	if l.Auto && len(ids) < 2 {
		return fmt.Errorf("VALIDATION_FAILED: auto requires at least two profiles / для автопереключения нужны два профиля")
	}
	for i, id := range ids {
		if id == "" || slices.Contains(ids[:i], id) {
			return fmt.Errorf("VALIDATION_FAILED: empty or duplicate profile / пропуск или повтор профиля")
		}
		p, err := scanTransportProfile(tx.QueryRow(transportProfileSelect+" WHERE id=?", id).Scan)
		if err != nil {
			return fmt.Errorf("VALIDATION_FAILED: unknown profile %q: %w", id, err)
		}
		if p.NodeID != l.ExitID {
			return fmt.Errorf("VALIDATION_FAILED: transport profile %s belongs to node %s, not exit %s", id, p.NodeID, l.ExitID)
		}
		if p.Role != transportprofile.RoleTransit || p.RevokedAt != nil {
			return fmt.Errorf("VALIDATION_FAILED: expected an active transit profile / нужен действующий профиль транзита")
		}
		if err := p.Validate(); err != nil {
			return err
		}
		if i == 0 {
			if l.Transport == "" && l.ProfileIDs != nil {
				l.Transport = string(p.Transport)
			}
			if string(p.Transport) != l.Transport {
				return fmt.Errorf("VALIDATION_FAILED: transport profile %s is %s, link transport is %s", id, p.Transport, l.Transport)
			}
		}
	}
	if l.Transport != "tcp" && l.Transport != "udp" {
		return fmt.Errorf("VALIDATION_FAILED: transport must be tcp or udp")
	}
	if l.Transport == "udp" && l.ProfileID == nil {
		return fmt.Errorf("VALIDATION_FAILED: udp link requires an explicitly defined hysteria2 transport profile")
	}
	return nil
}

// PlanLinkSelection checks either a legacy selection or an explicit ordered
// list. A single ID on a managed link pins one of its existing adapters.
func (s *Store) PlanLinkSelection(current *Link, pid *string, order TransportOrder) (*Link, error) {
	if current == nil {
		return nil, fmt.Errorf("VALIDATION_FAILED: link required")
	}
	l := *current
	if order.ProfileIDs != nil {
		if pid != nil {
			return nil, fmt.Errorf("VALIDATION_FAILED: choose profile_id or profile_ids / выберите один способ задания профилей")
		}
		l.Transport = ""
	} else if pid != nil && len(current.ProfileIDs) > 0 {
		if !slices.Contains(current.ProfileIDs, *pid) {
			return nil, fmt.Errorf("VALIDATION_FAILED: edit profile_ids to add another adapter / добавьте профиль в список транспортов")
		}
		order.ProfileIDs = append([]string{*pid}, slices.DeleteFunc(slices.Clone(current.ProfileIDs), func(id string) bool { return id == *pid })...)
		l.Transport = ""
	}
	l.ProfileID, l.TransportOrder = pid, order
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = validateSelection(tx, &l); err != nil {
		return nil, err
	}
	return &l, nil
}

func persistOrder(tx *sql.Tx, l *Link) error {
	if l.ProfileIDs == nil {
		_, err := tx.Exec("DELETE FROM link_transport_options WHERE link_id=?", l.ID)
		return err
	}
	data, err := json.Marshal(l.ProfileIDs)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO link_transport_options(link_id,profiles_json,auto) VALUES(?,?,?)
 ON CONFLICT(link_id) DO UPDATE SET profiles_json=excluded.profiles_json,auto=excluded.auto`, l.ID, string(data), l.Auto)
	return err
}

func (s *Store) AddLinkWithOrder(edgeID, exitID, transport string, priority int, pid *string, order TransportOrder) (*Link, error) {
	if order.ProfileIDs != nil && pid != nil {
		return nil, fmt.Errorf("VALIDATION_FAILED: set profile_id or profile_ids, not both")
	}
	id, err := randomID("lnk")
	if err != nil {
		return nil, err
	}
	l := &Link{ID: id, EdgeID: edgeID, ExitID: exitID, Transport: transport, Priority: priority, ProfileID: pid, TransportOrder: order, CreatedAt: time.Now().UTC()}
	tx, err := s.portTx()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = validateSelection(tx, l); err != nil {
		return nil, err
	}
	if _, err = tx.Exec(`INSERT INTO links(id, edge_id, exit_id, transport, priority, profile_id, created_at) VALUES (?,?,?,?,?,?,?)`,
		l.ID, l.EdgeID, l.ExitID, l.Transport, l.Priority, l.ProfileID, l.CreatedAt.Format(time.RFC3339Nano)); err != nil {
		return nil, err
	}
	if err = persistOrder(tx, l); err != nil {
		return nil, err
	}
	if edgeID != "" && os.Getenv("ARA_LOCAL_SUB_EDGE") == edgeID && os.Getenv("ARA_REQUIRE_SERVING_ROUTES") == "1" {
		if _, err = s.allocateRoute(tx, edgeID, exitID, nil); err != nil {
			return nil, err
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return l, nil
}

// ApplyLinkSelection changes the compatibility columns and adapter order as
// one atomic write. Repeating an applied plan is safe. A later manual choice
// cannot be overwritten by a stale plan or its rollback.
func (s *Store) ApplyLinkSelection(before, after *Link) (*Link, error) {
	if before == nil || after == nil || before.ID != after.ID || before.ExitID != after.ExitID || before.EdgeID != after.EdgeID {
		return nil, fmt.Errorf("VALIDATION_FAILED: invalid link change")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	current, err := scanLink(tx.QueryRow(linkSelect+" WHERE id=? AND revoked_at IS NULL", before.ID))
	if err != nil {
		return nil, err
	}
	if !before.SameSelection(current) && !after.SameSelection(current) {
		return nil, fmt.Errorf("PLAN_STALE: link changed / настройки связи уже изменены")
	}
	if err = validateSelection(tx, after); err != nil {
		return nil, err
	}
	if _, err = tx.Exec("UPDATE links SET profile_id=?,transport=? WHERE id=? AND revoked_at IS NULL", after.ProfileID, after.Transport, after.ID); err != nil {
		return nil, err
	}
	if err = persistOrder(tx, after); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return after, nil
}
