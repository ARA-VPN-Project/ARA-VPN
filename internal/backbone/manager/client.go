package manager

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"aravpn/internal/backbone"
)

const Runtime = "/run/ara-backbone"

// The management surface sees typed, non-secret observations only. It can
// change preference within an already provisioned pair using a local socket
// explicitly granted by the operator. There is no network control listener.
func ReadStatus(root, name, side string) (backbone.Status, error) {
	id, err := backbone.Instance(name, side)
	if err != nil {
		return backbone.Status{}, err
	}
	dir := filepath.Join(root, id)
	path := filepath.Join(dir, "status.json")
	for _, file := range []string{root, dir, path} {
		fi, err := os.Lstat(file)
		if err != nil {
			return backbone.Status{}, err
		}
		if fi.Mode()&os.ModeSymlink != 0 || fi.Mode().Perm()&0022 != 0 || file == path && (!fi.Mode().IsRegular() || fi.Size() > 8192) || file != path && !fi.IsDir() || root == Runtime && fi.Sys().(*syscall.Stat_t).Uid != 0 {
			return backbone.Status{}, errors.New("untrusted pair status / проверьте права на файл состояния")
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return backbone.Status{}, err
	}
	var s backbone.Status
	if len(b) > 8192 || json.Unmarshal(b, &s) != nil || s.Name != name || s.Side != side || len(s.Hash) != 64 || len(s.Paths) > 2 || len(s.Paths) < 1 {
		return backbone.Status{}, errors.New("invalid pair status / повреждён файл состояния пары")
	}
	return s, nil
}

func ListEdges(root string, now time.Time) []backbone.Status {
	out := []backbone.Status{}
	entries, err := os.ReadDir(root)
	if err != nil {
		return out
	}
	for _, f := range entries {
		name, ok := strings.CutSuffix(f.Name(), "-edge")
		if !ok || !f.IsDir() {
			continue
		}
		s, err := ReadStatus(root, name, backbone.Edge)
		if err != nil {
			continue
		}
		if !s.Fresh(now) {
			s.Route = "stale"
			s.Active = ""
			s.PeerConfirmed = false
			s.DirectRTT = nil
			s.DirectHealth = "unknown"
			s.TransportHealth = "unknown"
			s.ReturnSeconds = 0
			for i := range s.Paths {
				l := &s.Paths[i]
				l.State = "stale"
				l.RTT = nil
				l.Handshake = false
				l.WGUp = false
				l.OuterUp = false
				l.RecoverySeconds = 0
			}
		}
		out = append(out, s)
	}
	return out
}

func Change(ctx context.Context, root, name string, pref Preference) error {
	id, err := backbone.Instance(name, backbone.Edge)
	if err != nil {
		return err
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	c, err := d.DialContext(ctx, "unix", filepath.Join(root, id, "control.sock"))
	if err != nil {
		return errors.New("local controller unavailable, check --panel-user / нет доступа к контроллеру, проверьте --panel-user")
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(12 * time.Second))
	if err = json.NewEncoder(c).Encode(pref); err != nil {
		return err
	}
	var answer struct {
		OK bool `json:"ok"`
	}
	if err = json.NewDecoder(c).Decode(&answer); err != nil || !answer.OK {
		return errors.New("choice rejected, refresh the plan / выбор отклонён, обновите состояние")
	}
	return nil
}
