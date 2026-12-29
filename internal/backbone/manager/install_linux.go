//go:build linux

package manager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"aravpn/internal/backbone"
)

type candidate struct {
	Install installation `json:"install"`
	Until   time.Time    `json:"until"`
}

type backup struct {
	Previous *installation `json:"previous,omitempty"`
	Decision *decision     `json:"decision,omitempty"`
	Enabled  bool          `json:"enabled"`
	Running  bool          `json:"running"`
	Applied  string        `json:"applied"`
}

func sameInstall(a, b installation) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func system(ctx context.Context, action, id string) error {
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, ctl, "--quiet", action, "ara-backbone@"+id+".service")
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "SYSTEMD_PAGER=cat"}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("systemctl %s ara-backbone@%s: %w", action, id, err)
	}
	return nil
}
func remove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
func snapshot(ctx context.Context, id, hash string) (backup, error) {
	b := backup{Applied: hash}
	var inst installation
	err := readJSON(filepath.Join(stateRoot, id, "active.json"), &inst)
	if err == nil {
		if err := inst.validate(id); err != nil {
			return b, err
		}
		b.Previous = &inst
	} else if !errors.Is(err, os.ErrNotExist) {
		return b, err
	}
	b.Enabled = system(ctx, "is-enabled", id) == nil
	b.Running = system(ctx, "is-active", id) == nil
	if b.Previous == nil && (b.Running || b.Enabled) {
		return b, errors.New("unmanaged unit / служба уже используется")
	}
	var pref decision
	if err := readJSON(filepath.Join(stateDir, id, "choice.json"), &pref); err == nil {
		b.Decision = &pref
	} else if !errors.Is(err, os.ErrNotExist) {
		return b, err
	}
	return b, nil
}
func restore(id string, b backup) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := system(ctx, "stop", id); err != nil {
		return err
	}
	if err := remove(filepath.Join(runRoot, id, "candidate.json")); err != nil {
		return err
	}
	if err := cleanup(filepath.Join(runRoot, id)); err != nil {
		return err
	}
	previous := filepath.Join(stateRoot, id, "active.json")
	if b.Previous != nil {
		if err := b.Previous.validate(id); err != nil {
			return err
		}
		if err := writeJSON(previous, b.Previous, 0600); err != nil {
			return err
		}
	} else if err := remove(previous); err != nil {
		return err
	}
	if err := markStopped(id); err != nil {
		return err
	}
	choice := filepath.Join(stateDir, id, "choice.json")
	if b.Decision != nil {
		if err := writeJSON(choice, b.Decision, 0600); err != nil {
			return err
		}
	} else if err := remove(choice); err != nil {
		return err
	}
	action := "disable"
	if b.Enabled {
		action = "enable"
	}
	if err := system(ctx, action, id); err != nil {
		return err
	}
	if b.Running {
		if err := system(ctx, "start", id); err != nil {
			return err
		}
		if b.Previous == nil {
			return errors.New("no previous active configuration")
		}
		p, _ := b.Previous.Pair.Plan()
		for i := 0; i < 30; i++ {
			if s, e := ReadStatus(Runtime, b.Previous.Pair.Name, b.Previous.Side); e == nil && s.Fresh(time.Now()) && s.Hash == p.Hash {
				return nil
			}
			time.Sleep(500 * time.Millisecond)
		}
		return errors.New("previous service has not reported / проверьте восстановленную службу")
	}
	return nil
}

func rollback(id, hash string) error {
	var b backup
	file := filepath.Join(stateRoot, id, "rollback.json")
	if err := readJSON(file, &b); err != nil {
		return err
	}
	if b.Applied != hash || hash == "" {
		return errors.New("rollback hash mismatch / хеш не соответствует сохранённому откату")
	}
	if err := restore(id, b); err != nil {
		return err
	}
	return remove(file)
}

func apply(ctx context.Context, id string, inst installation) (s backbone.Status, err error) {
	if err = inst.validate(id); err != nil {
		return s, err
	}
	if err = verifyKey(ctx, inst, id); err != nil {
		return s, err
	}
	plan, err := inst.Pair.Plan()
	if err != nil {
		return s, err
	}
	// A candidate lives only in /run. On failure or restart after the deadline
	// the service reads the last known configuration from /etc.
	stage := filepath.Join(runRoot, id, "candidate.json")
	before, err := snapshot(ctx, id, plan.Hash)
	if err != nil {
		return s, err
	}
	if before.Running && before.Previous != nil && sameInstall(*before.Previous, inst) {
		old, e := ReadStatus(Runtime, inst.Pair.Name, inst.Side)
		if e == nil && old.Hash == plan.Hash && old.Fresh(time.Now()) && before.Enabled {
			return old, nil
		}
	}
	if inst.Side == backbone.Edge && inst.Pair.Mode == backbone.Auto {
		state := observe(inst, time.Now()).State
		if state == "ports_changed" {
			return s, errors.New("port list does not cover the installed adapters / проверьте порты действующих транспортов")
		}
		if state == "unknown" {
			return s, errors.New("no fresh adapter probes for this link / нет свежих проверок Edge для этой связи")
		}
	}
	network := newNetwork(plan, inst.Side, filepath.Join(runRoot, id), "")
	if err = network.checkOtherInstances(); err != nil {
		return s, err
	}
	if before.Previous == nil {
		if err = network.preflight(ctx); err != nil {
			return s, err
		}
	}
	if err = writeJSON(stage, candidate{Install: inst, Until: time.Now().Add(85 * time.Second)}, 0600); err != nil {
		return s, err
	}
	defer func() {
		if err != nil {
			if back := restore(id, before); back != nil {
				err = errors.Join(err, fmt.Errorf("rollback incomplete / не удалось откатить: %w", back))
			}
		}
	}()
	if err = system(ctx, "restart", id); err != nil {
		return s, err
	}
	timeout := time.NewTimer(54 * time.Second)
	defer timeout.Stop()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	var first time.Time
	for {
		select {
		case <-ctx.Done():
			return s, ctx.Err()
		case <-timeout.C:
			return s, errors.New("two-way checks failed, check the peer and firewall / проверьте второй узел и сетевой экран")
		case <-tick.C:
		}
		var e error
		s, e = ReadStatus(Runtime, inst.Pair.Name, inst.Side)
		if e == nil && s.Hash == plan.Hash && s.Fresh(time.Now()) && healthy(s) {
			if !first.IsZero() && s.At.After(first) {
				break
			}
			first = s.At
		} else {
			first = time.Time{}
		}
	}
	if err = system(ctx, "enable", id); err != nil {
		return s, err
	}
	err = commitInstallation(filepath.Join(stateRoot, id), stage, inst, before)
	return s, err
}

// The outer transaction restores the running instance on any error. Keep its
// last manual rollback point too if a late disk error interrupts the commit.
func commitInstallation(dir, stage string, inst installation, before backup) (err error) {
	file := filepath.Join(dir, "rollback.json")
	old, readErr := readLimited(file, 16384)
	missing := errors.Is(readErr, os.ErrNotExist)
	if readErr != nil && !missing {
		return readErr
	}
	defer func() {
		if err == nil {
			return
		}
		var recovery error
		if missing {
			recovery = remove(file)
		} else {
			recovery = writeFile(file, old, 0600)
		}
		if recovery != nil {
			err = errors.Join(err, fmt.Errorf("previous rollback record / предыдущая точка отката: %w", recovery))
		}
	}()
	if err = writeJSON(file, before, 0600); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(dir, "active.json"), inst, 0600); err != nil {
		return err
	}
	return remove(stage)
}

// markStopped also handles ExecStopPost after SIGKILL. A stale record carries
// no last-known RTT or up flags and can never authorise a mode change.
func markStopped(id string) error {
	file := filepath.Join(runRoot, id, "status.json")
	var inst installation
	if err := readJSON(filepath.Join(stateRoot, id, "active.json"), &inst); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return remove(file)
		}
		return err
	}
	if err := inst.validate(id); err != nil {
		return err
	}
	plan, err := inst.Pair.Plan()
	if err != nil {
		return err
	}
	var sel backbone.Selector
	s := sel.Observe(plan, inst.Side, time.Time{}, nil)
	s.Mode, s.Preferred, s.Route = inst.Pair.Mode, inst.Pair.Paths[0], "stale"
	s.AutoAvailable = inst.StatusFile != "" && inst.Pair.LinkID != ""
	for i := range s.Paths {
		s.Paths[i].State = "stale"
	}
	return writeJSON(file, s, 0644)
}
