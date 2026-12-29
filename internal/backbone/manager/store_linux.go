//go:build linux

package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"aravpn/internal/backbone"
	"golang.org/x/sys/unix"
)

const stateDir = "/var/lib/ara-backbone"

type installation struct {
	Pair       backbone.Pair `json:"pair"`
	Side       string        `json:"side"`
	StatusFile string        `json:"edge_status,omitempty"`
	PanelUID   int           `json:"panel_uid,omitempty"`
}

func (inst installation) validate(instance string) error {
	return inst.validateFor(instance, false)
}
func (inst installation) validateFor(instance string, trial bool) error {
	id, err := backbone.Instance(inst.Pair.Name, inst.Side)
	if err != nil || id != instance || inst.PanelUID < 0 {
		return errors.New("invalid pair instance / неверное имя пары")
	}
	if err := inst.Pair.Validate(); err != nil {
		return err
	}
	if inst.Side == backbone.Exit && (inst.StatusFile != "" || inst.PanelUID != 0) {
		return errors.New("only Edge reads ARA status and accepts local preferences / управление только на входе")
	}
	if !trial && inst.Side == backbone.Edge && inst.Pair.Mode == backbone.Auto && inst.StatusFile == "" {
		return errors.New("auto requires --edge-status / для автоматического режима нужен --edge-status")
	}
	if path := inst.StatusFile; path != "" {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) > 512 || !strings.HasPrefix(path, "/var/lib/") && !strings.HasPrefix(path, "/opt/") && !strings.HasPrefix(path, "/run/") {
			return errors.New("use a local Edge status file under /var/lib, /opt or /run / укажите локальный файл состояния Edge")
		}
	}
	return nil
}
func splitInstance(id string) (string, string, error) {
	name, side, ok := strings.Cut(id, "-")
	if !ok || !backbone.ValidName(name) || !backbone.ValidSide(side) {
		return "", "", errors.New("invalid pair instance / неверное имя пары")
	}
	return name, side, nil
}
func secureDir(path string, mode os.FileMode) error {
	if err := os.Mkdir(path, mode); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Sys().(*syscall.Stat_t).Uid != 0 || fi.Mode().Perm() & ^mode != 0 {
		return fmt.Errorf("unsafe owner or permissions / проверьте владельца и права %s", path)
	}
	if fi.Mode().Perm() != mode {
		return os.Chmod(path, mode)
	}
	return nil
}
func makeDirs(id string) error {
	if _, _, err := splitInstance(id); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("administrator required / нужны права администратора")
	}
	for _, base := range []string{stateRoot, stateDir, runRoot} {
		mode := os.FileMode(0700)
		if base == runRoot {
			mode = 0755
		}
		if err := secureDir(base, mode); err != nil {
			return err
		}
		if err := secureDir(filepath.Join(base, id), mode); err != nil {
			return err
		}
	}
	return nil
}
func lock(name string) (func(), error) {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("pair busy / пара уже настраивается")
	}
	return func() { f.Close() }, nil
}
func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > limit {
		return nil, errors.New("invalid regular file / проверьте файл")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("file too large / файл слишком большой")
	}
	return b, err
}
func readJSON(path string, v any) error {
	b, err := readLimited(path, 16384)
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("invalid pair file / повреждён файл пары")
	}
	return nil
}
func writeJSON(path string, v any, mode os.FileMode) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFile(path, append(b, '\n'), mode)
}
func writeFile(path string, b []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".pair-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(b); err != nil {
		return err
	}
	if err = f.Chmod(mode); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func publicKey(ctx context.Context, id string, generate bool) (string, error) {
	path := filepath.Join(stateRoot, id, "private.key")
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) && generate {
		key, e := execTool(ctx, nil, wg, "genkey")
		if e != nil {
			return "", e
		}
		defer clear(key)
		if e := writeFile(path, key, 0600); e != nil {
			return "", e
		}
		fi, err = os.Lstat(path)
	}
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 || fi.Sys().(*syscall.Stat_t).Uid != 0 {
		return "", errors.New("missing or unsafe WireGuard key, run keygen / выполните keygen и проверьте права 0600")
	}
	key, err := readLimited(path, 128)
	if err != nil {
		return "", err
	}
	defer clear(key)
	out, err := execTool(ctx, key, wg, "pubkey")
	if err != nil {
		return "", errors.New("cannot read WireGuard key / проверьте ключ WireGuard")
	}
	k := strings.TrimSpace(string(out))
	if !backbone.ValidKey(k) {
		return "", errors.New("invalid public key / неверный открытый ключ")
	}
	return k, nil
}
func verifyKey(ctx context.Context, inst installation, id string) error {
	key, err := publicKey(ctx, id, false)
	if err != nil {
		return err
	}
	local, _ := inst.Pair.Peers(inst.Side)
	if local.PublicKey != key {
		return errors.New("wrong local WireGuard key or side / открытый ключ не соответствует этой стороне")
	}
	return nil
}
