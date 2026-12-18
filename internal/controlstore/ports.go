package controlstore

import (
	"database/sql"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"aravpn/internal/accesshub"
	"aravpn/internal/portguard"
)

// The route registry is scoped to the Edge, not to the panel or the whole
// network. The first write obtains SQLite's writer lock before the read so
// independent CLI and panel processes cannot reserve the same free slot.
func (s *Store) portTx() (*sql.Tx, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	if _, err = tx.Exec("UPDATE route_ports SET port=port WHERE 0"); err != nil {
		tx.Rollback()
		return nil, err
	}
	return tx, nil
}

func (s *Store) reserved(edge string) map[int]portguard.Use {
	out := map[int]portguard.Use{}
	if edge == "" || os.Getenv("ARA_LOCAL_SUB_EDGE") != edge {
		return out
	}
	if ru, e := strconv.Atoi(os.Getenv("ARA_LOCAL_SUB_RU_PORT")); e == nil && ru > 0 {
		out[ru] = portguard.Direct
	}
	st := accesshub.ReadStatus(s.root)
	for _, b := range append(st.ActivePorts(), st.Reserved...) {
		if !b.UDP {
			out[b.Port] = b.Use
		}
	}

	return out
}

func (s *Store) SetManagementListen(addr string) {
	if b, err := portguard.Parse(addr, portguard.Admin); err == nil {
		s.management = b
	}
}

// Distinct hosts may use the same public port. No DNS resolution is
// attempted when comparing advertised addresses of other nodes.
func (s *Store) validateNodePort(tx *sql.Tx, id, addr string) error {
	if addr == "" {
		return nil
	}
	b, err := portguard.Parse(addr, portguard.Access)
	if err != nil || b.Host == "" {
		return errors.New("VALIDATION_FAILED: укажите адрес и порт входа / specify ingress host:port")
	}
	if id == os.Getenv("ARA_LOCAL_SUB_EDGE") && b.Overlaps(s.management) {
		return portguard.Conflict(b.Port, false, portguard.Admin, b.Use)
	}
	if u := s.reserved(id)[b.Port]; u != "" {
		return portguard.Conflict(b.Port, false, u, portguard.Access)
	}
	var n int
	if err = tx.QueryRow("SELECT COUNT(*) FROM route_ports WHERE edge_node_id=? AND port=?", id, b.Port).Scan(&n); err != nil {
		return err
	}
	if n != 0 {
		return portguard.Conflict(b.Port, false, portguard.Route, portguard.Access)
	}
	rows, err := tx.Query("SELECT ingress_addr FROM nodes WHERE id<>? AND revoked_at IS NULL AND ingress_addr<>'' AND COALESCE(remote_panel,'')=''", id)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var addr string
		if err := rows.Scan(&addr); err != nil {
			return err
		}
		other, err := portguard.Parse(addr, portguard.Access)
		if err == nil && b.Overlaps(other) {
			return portguard.Conflict(b.Port, false, other.Use, b.Use)
		}
	}
	return rows.Err()
}

func (s *Store) allocateRoute(tx *sql.Tx, edge, id string, additional []int) (int, error) {
	taken := s.reserved(edge)
	if edge == os.Getenv("ARA_LOCAL_SUB_EDGE") && s.management.Port > 0 {
		taken[s.management.Port] = portguard.Admin
	}
	for _, p := range additional {
		if p > 0 {
			taken[p] = portguard.Access
		}
	}
	var addr string
	err := tx.QueryRow("SELECT ingress_addr FROM nodes WHERE id=?", edge).Scan(&addr)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	if b, err := portguard.Parse(addr, portguard.Access); err == nil {
		taken[b.Port] = b.Use
	}
	rows, err := tx.Query("SELECT node_id,port FROM route_ports WHERE edge_node_id=?", edge)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	current := 0
	for rows.Next() {
		var node string
		var p int
		if err := rows.Scan(&node, &p); err != nil {
			return 0, err
		}
		if node == id {
			current = p
		} else {
			taken[p] = portguard.Route
		}
	}
	if err = rows.Err(); err != nil {
		return 0, err
	}
	if current != 0 {
		if u := taken[current]; u != "" {
			return 0, portguard.Conflict(current, false, u, portguard.Route)
		}
		return current, nil
	}
	base := RoutePortHashBase(id)
	for i := 0; i < 24000; i++ {
		p := 40000 + (base-40000+i)%24000
		if taken[p] != "" {
			continue
		}
		_, err = tx.Exec("INSERT INTO route_ports(edge_node_id,node_id,port,created_at) VALUES (?,?,?,?)", edge, id, p, time.Now().UTC().Format(time.RFC3339Nano))
		return p, err
	}
	return 0, fmt.Errorf("PORT_CONFLICT: нет свободного порта маршрута / no free route port")
}

// ValidateDirectPort applies equally to local creation, editing and CLI provisioning.
func (s *Store) ValidateDirectPort(edge string, p int) error {
	if p < 1 || p > 65535 {
		return errors.New("VALIDATION_FAILED: для прямого выхода нужен отдельный порт / direct route requires a dedicated port")
	}
	n, err := s.GetNode(edge)
	if err != nil {
		return err
	}
	b, err := portguard.Parse(n.IngressAddr, portguard.Access)
	if err != nil {
		return err
	}
	if b.Port == p {
		return portguard.Conflict(p, false, b.Use, portguard.Direct)
	}
	if edge == os.Getenv("ARA_LOCAL_SUB_EDGE") && s.management.Port == p {
		return portguard.Conflict(p, false, portguard.Admin, portguard.Direct)
	}
	if u := s.reserved(edge)[p]; u != "" && u != portguard.Direct {
		return portguard.Conflict(p, false, u, portguard.Direct)
	}
	var count int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM route_ports WHERE edge_node_id=? AND port=?", edge, p).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return portguard.Conflict(p, false, portguard.Route, portguard.Direct)
	}
	return nil
}

// ValidateTransitPorts keeps the Edge's loopback adapter separate from the
// Exit's server bind. Matching numbers on the two machines are harmless.
func (s *Store) ValidateTransitPorts(link Link, adapter, exit portguard.Binding) error {
	for _, side := range []struct {
		id   string
		bind portguard.Binding
	}{{link.EdgeID, adapter}, {link.ExitID, exit}} {
		b := side.bind
		n, err := s.GetNode(side.id)
		if err != nil {
			return err
		}
		if n.RevokedAt != nil {
			return errors.New("VALIDATION_FAILED: узел отозван / revoked node")
		}
		if n.IngressAddr != "" {
			ingress, err := portguard.Parse(n.IngressAddr, portguard.Access)
			if err != nil {
				return err
			}
			// A public DNS name does not prove a distinct local bind address.
			if ingress.Port == b.Port && !b.UDP && (ingress.Overlaps(b) || net.ParseIP(ingress.Host) == nil || net.ParseIP(b.Host) == nil) {
				return portguard.Conflict(b.Port, false, portguard.Access, b.Use)
			}
		}
		if !b.UDP {
			var count int
			if err = s.db.QueryRow("SELECT COUNT(*) FROM route_ports WHERE edge_node_id=? AND port=?", side.id, b.Port).Scan(&count); err != nil {
				return err
			}
			if count > 0 {
				return portguard.Conflict(b.Port, false, portguard.Route, b.Use)
			}
		}
		if side.id != os.Getenv("ARA_LOCAL_SUB_EDGE") {
			continue
		}
		st := accesshub.ReadStatus(s.root)
		if !b.UDP {
			if p, e := strconv.Atoi(os.Getenv("ARA_LOCAL_SUB_RU_PORT")); e == nil && p == b.Port {
				return portguard.Conflict(p, false, portguard.Direct, b.Use)
			}
			if b.Overlaps(s.management) {
				return portguard.Conflict(b.Port, false, portguard.Admin, b.Use)
			}
			for _, p := range st.TLS {
				if p == b.Port {
					return portguard.Conflict(p, false, portguard.Access, b.Use)
				}
			}
		}
		for _, other := range append(st.ActivePorts(), st.Reserved...) {
			if !other.Overlaps(b) {
				continue
			}
			if b.Use == portguard.Adapter && other.Use == portguard.Adapter && st.AdapterOwners[net.JoinHostPort(b.Host, strconv.Itoa(b.Port))] == link.ExitID {
				continue
			}
			return portguard.Conflict(b.Port, b.UDP, other.Use, b.Use)
		}
	}
	return nil
}
