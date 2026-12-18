// ara-service-update is a Debian maintainer-script helper. It is not a
// daemon. It bridges upgrades started by clients predating service plans.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"aravpn/internal/updateservice"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "ARA: ошибка перезапуска служб / service upgrade failed:", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 2 || os.Geteuid() != 0 || os.Getenv("DPKG_MAINTSCRIPT_NAME") != "postinst" || os.Args[1] != os.Getenv("DPKG_MAINTSCRIPT_PACKAGE") {
		return fmt.Errorf("requires package postinst")
	}
	switch os.Args[1] {
	case "ara", "ara-edge", "ara-control", "ara-engine":
	default:
		return fmt.Errorf("unexpected package")
	}
	// postinst execs us directly. The original CLI keeps running even
	// after dpkg has replaced /usr/bin/ara. It handles the standard units
	// itself. Do not inspect command lines, which may contain secrets.
	parent := os.Getppid()
	path := fmt.Sprintf("/proc/%d", parent)
	var legacy bool
	if data, err := os.ReadFile(filepath.Join(path, "status")); err == nil {
		for line := range strings.SplitSeq(string(data), "\n") {
			if rest, ok := strings.CutPrefix(line, "PPid:"); ok {
				legacy = legacyUpdater(strings.TrimSpace(rest), os.Readlink)
				break
			}
		}
	}
	return updateservice.UpgradePackage(os.Args[1], legacy)
}

func legacyUpdater(pid string, readlink func(string) (string, error)) bool {
	exe, err := readlink(filepath.Join("/proc", pid, "exe"))
	return err == nil && strings.TrimSuffix(exe, " (deleted)") == "/usr/bin/ara"
}
