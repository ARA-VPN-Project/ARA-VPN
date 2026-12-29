package main

// Edge owns the set of permitted loopback listeners. Control may order
// staged profile IDs but can never publish socket addresses or canaries.
import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"aravpn/core/health"
)

const maxTransitPaths = 8

type transitDeployment struct {
	LinkID   string `json:"link_id"`
	ExitID   string `json:"exit_id"`
	Adapters []struct {
		ProfileID   string `json:"profile_id"`
		SOCKSAddr   string `json:"socks_addr"`
		ServicePort int    `json:"service_port,omitempty"`
		Network     string `json:"network,omitempty"`
	} `json:"adapters"`
}

var validTransitID = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")

func trustedTransitFile(fi os.FileInfo) bool {
	stat, ok := fi.Sys().(*syscall.Stat_t)
	return ok && (stat.Uid == 0 || int(stat.Uid) == os.Geteuid()) && fi.Mode().Perm()&0022 == 0
}

func readTransitDeployment(path string) (transitDeployment, error) {
	var d transitDeployment
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || !trustedTransitFile(fi) || fi.Size() > 16384 {
		return d, errors.New("need a protected, regular deployment file up to 16 KiB")
	}
	file, err := os.Open(path)
	if err != nil {
		return d, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(fi, opened) || !trustedTransitFile(opened) {
		return d, errors.New("deployment changed during load")
	}
	b, err := io.ReadAll(io.LimitReader(file, 16385))
	if err != nil || len(b) > 16384 {
		return d, errors.New("cannot read deployment")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&d) != nil || dec.Decode(new(any)) != io.EOF || !validTransitID.MatchString(d.LinkID) || !validTransitID.MatchString(d.ExitID) ||
		len(d.Adapters) == 0 || len(d.Adapters) > maxTransitPaths {
		return d, errors.New("invalid adapter deployment")
	}
	return d, nil
}

// Read descriptors only at startup. Removing a descriptor while running
// must not silently restore a legacy route. Restaging requires a restart.
func loadTransitSets(cfg *edgeConfig, dir string, hc health.Config, now time.Time) (map[string]*transitSet, error) {
	if dir == "" {
		return nil, nil
	}
	if cfg.LocalPanel == nil || !filepath.IsAbs(cfg.LocalPanel.Database) || cfg.LocalPanel.EdgeID == "" {
		return nil, errors.New("ARA_TRANSIT_DIR requires a local control database and Edge ID")
	}
	fi, err := os.Lstat(filepath.Clean(dir))
	if !filepath.IsAbs(dir) || err != nil || !fi.IsDir() || !trustedTransitFile(fi) {
		return nil, errors.New("ARA_TRANSIT_DIR must be a protected absolute directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	byID := map[string]exitNode{}
	reserved := map[uint16]bool{}
	reserve := func(addr string) {
		_, p, err := net.SplitHostPort(addr)
		if err == nil {
			if n, err := strconv.ParseUint(p, 10, 16); err == nil {
				reserved[uint16(n)] = true
			}
		}
	}
	reserve(cfg.AccessListen)
	reserve(cfg.SOCKSListen)
	for _, r := range cfg.Routes {
		reserve(r.Listen)
	}
	for _, e := range cfg.Exits {
		if _, ok := byID[e.ID]; ok {
			return nil, errors.New("duplicate exit id")
		}
		byID[e.ID] = e
	}
	sets := map[string]*transitSet{}
	used := map[string]bool{}
	usedLinks := map[string]bool{}
	// A failed probe immediately disqualifies this adapter. On recovery it
	// must pass the usual success threshold and stability window before
	// preempting a healthy reserve, even after a single failed probe.
	hc.FailThreshold = 1
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		d, err := readTransitDeployment(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", entry.Name(), err)
		}
		e, ok := byID[d.ExitID]
		if !ok || entry.Name() != d.ExitID+".json" || e.Role != "foreign" || e.Backbone != nil || usedLinks[d.LinkID] {
			return nil, fmt.Errorf("%s: expected one unique link for a configured, non-backbone foreign exit", entry.Name())
		}
		usedLinks[d.LinkID] = true
		paths := &transitSet{panel: *cfg.LocalPanel, linkID: d.LinkID, exitID: d.ExitID, maxAge: hc.MaxObservationAge, adapters: map[string]transitAdapter{}}
		for _, a := range d.Adapters {
			if (a.ServicePort != 0 || a.Network != "") && (a.ServicePort < 1 || a.ServicePort > 65535 || a.Network != "tcp" && a.Network != "udp") {
				return nil, fmt.Errorf("%s: invalid inter-node service port / неверный порт транзита", entry.Name())
			}
			ap, err := netip.ParseAddrPort(a.SOCKSAddr)
			if err != nil || ap.Addr() != netip.MustParseAddr("127.0.0.1") || ap.Port() < 1024 || ap.String() != a.SOCKSAddr ||
				!validTransitID.MatchString(a.ProfileID) || paths.adapters[a.ProfileID].tracker != nil || used[a.SOCKSAddr] || reserved[ap.Port()] {
				return nil, fmt.Errorf("%s: need distinct staged profile IDs and unreserved 127.0.0.1 ports >=1024", entry.Name())
			}
			for _, other := range cfg.Exits {
				if other.ID != d.ExitID && other.socksEndpoint() == a.SOCKSAddr {
					return nil, errors.New("adapter already bound to another exit")
				}
			}
			used[a.SOCKSAddr] = true
			tracker, err := health.NewTracker(hc, now)
			if err != nil {
				return nil, err
			}
			paths.adapters[a.ProfileID] = transitAdapter{addr: a.SOCKSAddr, tracker: tracker, servicePort: a.ServicePort, network: a.Network}
			paths.approved = append(paths.approved, a.ProfileID)
		}
		sets[e.ID] = paths
	}
	if len(sets) == 0 {
		return nil, errors.New("ARA_TRANSIT_DIR contains no exit descriptors")
	}
	return sets, nil
}

type transitOrder struct {
	ids       []string
	automatic bool
}

var errTransitOrder = errors.New("no valid approved transit configuration")

// Read order and revocations from a single read-only snapshot. An unreadable
// or stale mapping refuses new flows rather than using an unapproved default.
func (s *transitSet) readOrder(parent context.Context) (transitOrder, error) {
	ctx, cancel := context.WithTimeout(parent, time.Second)
	defer cancel()
	u := url.URL{Scheme: "file", Path: s.panel.Database, RawQuery: "mode=ro&_pragma=busy_timeout(500)"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return transitOrder{}, err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return transitOrder{}, err
	}
	defer tx.Rollback()
	var raw *string
	var first string
	var auto int
	err = tx.QueryRowContext(ctx, `SELECT l.profile_id,o.profiles_json,COALESCE(o.auto,0)
        FROM links l
        JOIN nodes e ON e.id=l.edge_id AND e.role='ru' AND e.revoked_at IS NULL
        JOIN nodes x ON x.id=l.exit_id AND x.role='foreign' AND x.revoked_at IS NULL
        LEFT JOIN link_transport_options o ON o.link_id=l.id
        WHERE l.id=? AND l.edge_id=? AND l.exit_id=? AND l.revoked_at IS NULL`, s.linkID, s.panel.EdgeID, s.exitID).Scan(&first, &raw, &auto)
	if err != nil {
		return transitOrder{}, err
	}
	ids := []string{first}
	if raw != nil && (len(*raw) > 4096 || json.Unmarshal([]byte(*raw), &ids) != nil) {
		return transitOrder{}, errTransitOrder
	}
	if auto < 0 || auto > 1 || auto == 1 && len(ids) < 2 || len(ids) == 0 || len(ids) > len(s.adapters) || first != ids[0] {
		return transitOrder{}, errTransitOrder
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if _, ok := s.adapters[id]; !ok || seen[id] {
			return transitOrder{}, errTransitOrder
		}
		seen[id] = true
		var valid int
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM transport_profiles WHERE id=? AND node_id=? AND role='transit' AND revoked_at IS NULL`, id, s.exitID).Scan(&valid)
		if err != nil {
			return transitOrder{}, errTransitOrder
		}
	}
	return transitOrder{ids: ids, automatic: auto == 1}, nil
}
