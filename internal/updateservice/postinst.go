package updateservice

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Old updaters record dpkg outcomes but not the unit set. Keep a small,
// root-only snapshot until every restarted service is ready. This lives
// outside the CLI state directory because dpkg doesn't know its location.
const pendingDir = "/var/lib/ara-service-update"

// UpgradePackage runs only inside dpkg's serialized configure operation.
func UpgradePackage(pkg string, skipStandard bool) error {
	return live().upgradePackage(pkg, skipStandard)
}

// RecoverPostinst handles a retry by a newer CLI after a legacy update.
// Its dpkg pass deliberately skips maintainer-script restarts. Rediscovery
// alone would miss a process that failed during a previous restart.
func RecoverPostinst(packages []string) error {
	s := live()
	for _, pkg := range packages {
		if err := s.resumePostinst(pkg, false); err != nil {
			return err
		}
	}
	return nil
}

func (s system) pendingPath(pkg string) (string, error) {
	switch pkg {
	case "ara", "ara-control", "ara-engine", "ara-edge":
	default:
		return "", errors.New("invalid restart package")
	}
	dir := s.path(pendingDir)
	info, err := os.Lstat(dir)
	if err == nil {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !info.IsDir() || info.Mode().Perm()&0077 != 0 || !ok || int(st.Uid) != os.Geteuid() {
			return "", errors.New("unsafe restart state directory")
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}
	return filepath.Join(dir, pkg+".json"), nil
}

func syncDirectory(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (s system) upgradePackage(pkg string, skipStandard bool) error {
	if err := s.resumePostinst(pkg, true); err != nil {
		return err
	}
	plan, err := s.discover([]string{pkg}, true, skipStandard)
	if err != nil || len(plan.Units) == 0 {
		return err
	}
	dir := s.path(pendingDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	path, err := s.pendingPath(pkg)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".restart-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(plan); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	if err = syncDirectory(dir); err != nil {
		return err
	}
	if err = syncDirectory(filepath.Dir(dir)); err != nil {
		return err
	}
	return s.resumePostinst(pkg, true)
}

func (s system) resumePostinst(pkg string, configuring bool) error {
	path, err := s.pendingPath(pkg)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var plan Plan
	if json.Unmarshal(data, &plan) != nil || len(plan.Units) == 0 || plan.CheckPackages([]string{pkg}) != nil {
		return fmt.Errorf("invalid restart state for %s", pkg)
	}
	plan.maintainer = configuring
	if err = s.apply(plan, nil); err != nil {
		return fmt.Errorf("%s pending restart: %w", pkg, err)
	}
	if err = os.Remove(path); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}
