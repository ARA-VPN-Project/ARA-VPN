//go:build linux

package manager

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"aravpn/core/schema"
	"aravpn/internal/backbone"
)

func operating(result any, err error) (any, string, error) {
	if err != nil {
		return nil, schema.CodeUnavailable, err
	}
	return result, "", nil
}
func operate(ctx context.Context, action string, o options, p backbone.Pair) (any, string, error) {
	id := o.instance
	if _, _, err := splitInstance(id); err != nil {
		return bad(err)
	}
	if action == "status" || action == "set" {
		s, err := current(o.name, o.side)
		if err != nil {
			return operating(nil, err)
		}
		if action == "status" {
			return s, "", nil
		}
		if s.Hash != o.hash {
			return nil, schema.CodePlanStale, errors.New("stale plan / план устарел")
		}
		if o.primary == "" {
			o.primary = s.Preferred
		}
		if err := Change(ctx, Runtime, o.name, Preference{Hash: o.hash, Mode: o.mode, Preferred: o.primary, Retry: o.retry}); err != nil {
			return operating(nil, err)
		}
		return operating(current(o.name, o.side))
	}
	if os.Geteuid() != 0 {
		return nil, schema.CodePermission, errors.New("administrator required / нужны права администратора")
	}
	if err := makeDirs(id); err != nil {
		return operating(nil, err)
	}
	if action == "run" {
		return operating(nil, runInstalled(ctx, id))
	}
	if action == "cleanup" {
		dir := filepath.Join(runRoot, id)
		unlock, err := lock(filepath.Join(dir, "running.lock"))
		if err != nil {
			return operating(nil, err)
		}
		defer unlock()
		if err = cleanup(dir); err == nil {
			err = markStopped(id)
		}
		return operating(nil, err)
	}
	unlock, err := lock(filepath.Join(runRoot, id, "operation.lock"))
	if err != nil {
		return nil, schema.CodeConflict, err
	}
	defer unlock()
	switch action {
	case "keygen":
		pub, err := publicKey(ctx, id, true)
		return operating(map[string]string{"name": o.name, "side": o.side, "public_key": pub}, err)
	case "rollback":
		if err := rollback(id, o.hash); err != nil {
			return nil, schema.CodePartial, err
		}
		return map[string]bool{"restored": true}, "", nil
	case "apply", "test":
		inst := installation{Pair: p, Side: o.side, StatusFile: o.statusFile}
		if o.user != "" {
			u, e := user.Lookup(o.user)
			if e != nil {
				return bad(errors.New("unknown panel service user / проверьте учётную запись службы панели"))
			}
			inst.PanelUID, e = strconv.Atoi(u.Uid)
			if e != nil || inst.PanelUID <= 0 {
				return bad(errors.New("use an unprivileged panel user / выберите непривилегированную учётную запись панели"))
			}
		}
		if action == "test" {
			// Trial has no routing rules, no service installation and no persistence.
			ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
			defer cancel()
			return operating(runPair(ctx, id, inst, true, time.Time{}))
		}
		return operating(apply(ctx, id, inst))
	}
	return bad(fmt.Errorf("unknown command / неизвестная команда"))
}
