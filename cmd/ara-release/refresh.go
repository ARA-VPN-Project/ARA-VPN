package main

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"aravpn/core/policy"
	"aravpn/core/update"
)

const (
	roleLimit    = 1 << 20
	packageLimit = 48 << 20
	bundleLimit  = 160 << 20
)

var versionDir = regexp.MustCompile(`^(0|[1-9][0-9]{0,7})([.](0|[1-9][0-9]{0,7})){2}$`)
var offlineRoles = []string{update.RoleFileRoot, update.RoleFileSnapshot, update.RoleFileTargets}

func readSeedFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 128 {
		return nil, errors.New("expected a private, owner-only role seed file")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("invalid Ed25519 seed file")
	}
	return seed, nil
}

func runRefresh(args []string) error {
	f := flag.NewFlagSet("refresh", flag.ContinueOnError)
	source := f.String("source", "", "read-only approved release directories")
	output := f.String("output", "", "directory for static HTTPS ZIPs")
	anchor := f.String("anchor", "", "trusted root public key file")
	key := f.String("timestamp-key", "", "private timestamp seed file")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *source == "" || *output == "" || *anchor == "" || *key == "" || f.NArg() != 0 {
		return errors.New("usage: ara-release refresh -source DIR -output DIR -anchor FILE -timestamp-key FILE")
	}
	pub, err := os.ReadFile(*anchor)
	if err != nil {
		return err
	}
	seed, err := readSeedFile(*key)
	if err != nil {
		return err
	}
	return refreshChannel(*source, *output, []string{strings.TrimSpace(string(pub))}, ed25519.NewKeyFromSeed(seed), time.Now().UTC())
}

// The input tree is owned by the release operator. Only exact, signed names
// are eligible for the public archive. Never recurse into an operator tree.
func readInput(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit {
		return nil, fmt.Errorf("missing or invalid release file %s", filepath.Base(path))
	}
	return os.ReadFile(path)
}

func refreshChannel(source, output string, anchor []string, key ed25519.PrivateKey, now time.Time) error {
	entries, err := os.ReadDir(source)
	if err != nil {
		return err
	}
	var versions []string
	for _, e := range entries {
		if e.IsDir() && versionDir.MatchString(e.Name()) {
			versions = append(versions, e.Name())
		}
	}
	if len(versions) == 0 {
		return errors.New("no approved releases")
	}
	sort.Slice(versions, func(i, j int) bool { return update.CompareVersions(versions[i], versions[j]) < 0 })
	if err := os.MkdirAll(output, 0755); err != nil {
		return err
	}
	unlock, err := policy.LockDir(output)
	if err != nil {
		return err
	}
	defer unlock()
	stable := filepath.Join(output, "stable.zip")
	current, err := os.Readlink(stable)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if current != "" {
		v := strings.TrimSuffix(strings.TrimPrefix(current, "ARA-VPN-"), ".zip")
		if !versionDir.MatchString(v) || current != "ARA-VPN-"+v+".zip" || update.CompareVersions(versions[len(versions)-1], v) < 0 {
			return errors.New("refusing to move stable backwards")
		}
	}
	var errs []error
	for i, v := range versions {
		// Expiring historical releases must not prevent renewal of stable.
		if err := publishVersion(source, output, v, anchor, key, now, i == len(versions)-1, current); err != nil {
			if errors.Is(err, update.ErrReleaseExpired) && i < len(versions)-1 && current != "ARA-VPN-"+v+".zip" {
				fmt.Fprintln(os.Stderr, "offline approval ended, skipping archived version", v)
				continue
			}
			errs = append(errs, fmt.Errorf("%s: %w", v, err))
		}
	}
	return errors.Join(errs...)
}

// Require monotonic counters even if the publisher's clock goes backwards
// or someone accidentally restores an old approved directory.
func checkPrevious(output, dir, version string, next update.RepoState) error {
	entries, err := os.ReadDir(output)
	if err != nil {
		return err
	}
	for _, e := range entries {
		other := strings.TrimSuffix(strings.TrimPrefix(e.Name(), "ARA-VPN-"), ".zip")
		if e.Name() != "ARA-VPN-"+other+".zip" || !versionDir.MatchString(other) {
			continue
		}
		if err := compareArchive(filepath.Join(output, e.Name()), dir, update.CompareVersions(version, other), next); err != nil {
			return fmt.Errorf("%s: %w", e.Name(), err)
		}
	}
	return nil
}

// A renewed historical ZIP must remain older than every newer release.
// Reusing a role version is safe only for byte-identical metadata.
func compareArchive(path, dir string, order int, next update.RepoState) error {
	z, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer z.Close()
	for _, name := range []string{"root", "timestamp", "snapshot", "targets"} {
		r, err := z.Open(name + ".json")
		if err != nil {
			return err
		}
		b, err := io.ReadAll(io.LimitReader(r, roleLimit+1))
		r.Close()
		if err != nil || len(b) > roleLimit {
			return errors.New("invalid published metadata")
		}
		var doc struct {
			Signed struct {
				Version int `json:"version"`
			} `json:"signed"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			return err
		}
		old, newVer := doc.Signed.Version, next.RoleVersions[name]
		if old < 1 || (order < 0 && newVer >= old) || (order > 0 && newVer <= old) || (order == 0 && newVer < old) {
			return fmt.Errorf("refusing rollback or reused %s generation", name)
		}
		if newVer == old {
			data, err := os.ReadFile(filepath.Join(dir, name+".json"))
			if err != nil || !bytes.Equal(b, data) {
				return fmt.Errorf("changed %s with unchanged version", name)
			}
		}
	}
	return nil
}

func publishVersion(source, output, version string, anchor []string, key ed25519.PrivateKey, now time.Time, latest bool, current string) error {
	input := filepath.Join(source, version)
	tmp, err := os.MkdirTemp(output, ".refresh-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, name := range offlineRoles {
		b, err := readInput(filepath.Join(input, name), roleLimit)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(tmp, name), b, 0600); err != nil {
			return err
		}
	}
	until, err := update.RenewTimestamp(tmp, anchor, key, now)
	if err != nil {
		return err
	}
	name := "ARA-VPN-" + version + ".zip"
	dest := filepath.Join(output, name)
	candidate := filepath.Join(tmp, name)
	state, err := makeVerifiedBundle(candidate, tmp, input, version, anchor, now)
	if err != nil {
		return err
	}
	if err := checkPrevious(output, tmp, version, state); err != nil {
		return err
	}
	if err := os.Chmod(candidate, 0644); err != nil {
		return err
	}
	if err := os.Rename(candidate, dest); err != nil {
		return err
	}
	if latest && current != name {
		link := filepath.Join(tmp, "stable.zip")
		if err := os.Symlink(name, link); err != nil {
			return err
		}
		if err := os.Rename(link, filepath.Join(output, "stable.zip")); err != nil {
			return err
		}
	}
	fmt.Printf("verified %s timestamp=%d offline-expiry=%s\n", name, state.RoleVersions["timestamp"], until.Format(time.RFC3339))
	if until.Sub(now) <= 30*24*time.Hour {
		fmt.Fprintln(os.Stderr, "WARNING: offline metadata expires within 30 days:", version)
	}
	return nil
}

// Store already-compressed DEBs without recompression. Verify and write the
// very same bytes, one package at a time, before exposing a new archive.
func makeVerifiedBundle(path, dir, input, version string, anchor []string, now time.Time) (update.RepoState, error) {
	var state update.RepoState
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return state, err
	}
	defer f.Close()
	w := zip.NewWriter(f)
	add := func(name string, data []byte) error {
		entry, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			return err
		}
		_, err = entry.Write(data)
		return err
	}
	for _, name := range []string{update.RoleFileRoot, update.RoleFileSnapshot, update.RoleFileTargets, update.RoleFileTimestamp} {
		b, err := readInput(filepath.Join(dir, name), roleLimit)
		if err != nil {
			return state, err
		}
		if err := add(name, b); err != nil {
			return state, err
		}
	}
	for _, arch := range []string{"amd64", "arm64", "armhf"} {
		for _, comp := range []string{"ara", "ara-control", "ara-edge", "ara-engine"} {
			name := comp + "_" + version + "_" + arch + ".deb"
			data, err := readInput(filepath.Join(input, name), packageLimit)
			if err != nil {
				return state, err
			}
			sel := update.Selector{Component: comp, OS: "linux", Arch: arch, Channel: "stable", CoreAPI: 1, SchemaVer: 1}
			t, next, err := update.VerifyTUF(dir, anchor, sel, data, state, now)
			if err != nil {
				return state, err
			}
			if t.URL != name || t.Version != version || t.Format != "deb" || t.Length != int64(len(data)) {
				return state, fmt.Errorf("unexpected signed target for %s", name)
			}
			state = next
			if err := add(name, data); err != nil {
				return state, err
			}
		}
	}
	if err := w.Close(); err != nil {
		return state, err
	}
	info, err := f.Stat()
	if err != nil || info.Size() > bundleLimit {
		return state, errors.New("archive exceeds client limit")
	}
	if err := f.Sync(); err != nil {
		return state, err
	}
	return state, f.Close()
}
