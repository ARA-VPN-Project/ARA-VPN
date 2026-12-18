package main

import (
	"context"
	"database/sql"
	"net"
	"net/url"
	"slices"
	"strconv"
	"time"
)

// A listener, not a row in a sharing link, is the access boundary. An
// allowed policy exit must not authorize its dedicated pinned listener.
type liveAccess struct {
	dev      deviceAuth
	pin      string
	method   string
	returnID [16]byte
	port     int
	peer     net.Conn
}

func (dp *edgeDatapath) accessOK(a liveAccess, now time.Time) bool {
	d, ok := dp.byDeviceID[a.dev.DeviceID]
	if !ok || d.UUID != a.dev.UUID || d.SOCKSUser != a.dev.SOCKSUser || d.SOCKSPass != a.dev.SOCKSPass || d.SubID != a.dev.SubID || d.ExpiresUnix > 0 && now.Unix() >= d.ExpiresUnix {
		return false
	}
	c := dp.cfg
	if a.method == "trojan" && !c.TrojanIngress && !dp.hubTrojan.Load() {
		return false
	}
	if a.returnID != ([16]byte{}) {
		if c.returns == nil || !dp.hubMethods.permits(a.method) {
			return false
		}
		if _, ok := c.returns.byKey[a.returnID]; !ok {
			return false
		}
	}
	if c.LocalPanel != nil && now.Sub(time.Unix(0, dp.localPanelVerified.Load())) > 15*time.Second {
		return false
	}
	if c.LocalPanel == nil && a.pin == "" {
		return true
	}
	for i := range c.Subscriptions {
		sub := &c.Subscriptions[i]
		if sub.SubscriptionID != d.SubID {
			continue
		}
		if c.LocalPanel == nil {
			return sub.routeAllowed(a.pin)
		}
		if !sub.permits(a.port, a.method) {
			return false
		}
		if a.pin == "" {
			return sub.PolicyRouting
		}
		if a.port <= 0 || sub.ProfileBudgets[a.port] == "" || !slices.Contains(sub.LocalPinnedRoutes, a.pin) {
			return false
		}
		for _, route := range c.Routes {
			if route.ExitID != a.pin {
				continue
			}
			_, text, err := net.SplitHostPort(route.Listen)
			if err == nil && text == strconv.Itoa(a.port) {
				return true
			}
		}
		return false
	}
	return false
}

// Registration and reload share the same lock, including the second
// credential check between parsing the client hello and acknowledging it.
func (dp *edgeDatapath) bindAccess(conn net.Conn, dev deviceAuth, pin string) bool {
	return dp.bindMethod(conn, dev, pin, "tcp")
}

func (dp *edgeDatapath) bindMethod(conn net.Conn, dev deviceAuth, pin, method string) bool {
	a := liveAccess{dev: dev, pin: pin, port: listenerKey(conn, pin), method: method}
	dp.mu.Lock()
	defer dp.mu.Unlock()
	return dp.registerAccess(conn, a)
}

// Caller holds dp.mu. Recheck the method even for an authenticated device.
func (dp *edgeDatapath) registerAccess(conn net.Conn, a liveAccess) bool {
	if !dp.accessOK(a, time.Now()) {
		return false
	}
	if dp.live == nil {
		dp.live = make(map[net.Conn]liveAccess)
	}
	dp.live[conn] = a
	dp.ident[conn] = a.dev.DeviceID
	return true
}

func (dp *edgeDatapath) attachPeer(c, peer net.Conn) bool {
	dp.mu.Lock()
	defer dp.mu.Unlock()
	a, ok := dp.live[c]
	if !ok {
		return dp.cfg.LocalPanel == nil && dp.ident[c] != ""
	} // legacy embedded relay callers
	if !dp.accessOK(a, time.Now()) {
		return false
	}
	a.peer = peer
	dp.live[c] = a
	return true
}

func (dp *edgeDatapath) pruneAccess() {
	now := time.Now()
	var closeList []net.Conn
	dp.mu.Lock()
	for c, a := range dp.live {
		if dp.accessOK(a, now) {
			continue
		}
		delete(dp.live, c)
		delete(dp.ident, c)
		closeList = append(closeList, c)
		if a.peer != nil {
			closeList = append(closeList, a.peer)
		}
	}
	dp.mu.Unlock()
	for _, c := range closeList {
		_ = c.SetDeadline(now)
	}
	for _, c := range closeList {
		_ = c.Close()
	}
}

// Watch committed SQLite changes through a single read-only connection.
// No new tables, triggers, open transactions or file watchers. Re-read the
// complete config every two seconds even if the DB is replaced in place.
type localWatch struct {
	path    string
	db      *sql.DB
	version int64
	full    time.Time
}

func (w *localWatch) close() {
	if w.db != nil {
		_ = w.db.Close()
		w.db = nil
	}
}
func (w *localWatch) due(ctx context.Context, path string) bool {
	now := time.Now()
	full := now.Sub(w.full) >= 2*time.Second || w.path != path
	if full {
		w.full = now
		w.close()
		w.path = path
	}
	if w.db == nil {
		u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_pragma=busy_timeout(75)"}
		db, err := sql.Open("sqlite", u.String())
		if err != nil {
			return full
		}
		db.SetMaxOpenConns(1)
		w.db = db
	}
	var v int64
	if err := w.db.QueryRowContext(ctx, "PRAGMA data_version").Scan(&v); err != nil {
		w.close()
		return full
	}
	changed := v != w.version
	w.version = v
	return full || changed
}
