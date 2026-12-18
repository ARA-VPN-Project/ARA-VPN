package main

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aravpn/core/update"
)

func mustOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func fileBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	mustOK(t, err)
	return b
}

func testRoles(t *testing.T) update.TUFKeys {
	seed := func() (s [32]byte) { _, err := rand.Read(s[:]); mustOK(t, err); return }
	k, err := update.NewTUFKeys(seed(), seed(), seed(), seed())
	mustOK(t, err)
	return k
}

func testBase(t *testing.T, source, version string, k update.TUFKeys, generation int) {
	t.Helper()
	d := filepath.Join(source, version)
	mustOK(t, os.MkdirAll(d, 0700))
	var targets []update.Target
	for _, comp := range []string{"ara", "ara-edge", "ara-engine", "ara-control"} {
		for _, arch := range []string{"amd64", "arm64", "armhf"} {
			name := comp + "_" + version + "_" + arch + ".deb"
			data := []byte("inert model: " + name)
			mustOK(t, os.WriteFile(filepath.Join(d, name), data, 0600))
			targets = append(targets, update.Target{Component: comp, OS: "linux", Arch: arch, Format: "deb", Version: version,
				MinCoreAPI: 1, SchemaRange: "1-1", Length: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data)), URL: name})
		}
	}
	mustOK(t, update.BuildReleaseTUF(d, k, generation, targets...))
	// The publisher must never require the original, now stale timestamp.
	mustOK(t, os.Remove(filepath.Join(d, update.RoleFileTimestamp)))
	mustOK(t, os.WriteFile(filepath.Join(d, "do-not-publish"), []byte("excluded"), 0600))
}

func verifyZip(t *testing.T, path, version string, anchor []string, prev update.RepoState, at time.Time) (update.RepoState, error) {
	t.Helper()
	d := t.TempDir()
	z, err := zip.OpenReader(path)
	mustOK(t, err)
	defer z.Close()
	if len(z.File) != 16 {
		t.Fatal("unexpected ZIP contents")
	}
	for _, f := range z.File {
		if f.Name != filepath.Base(f.Name) || !f.Mode().IsRegular() {
			t.Fatal("expected flat files")
		}
		r, err := f.Open()
		mustOK(t, err)
		b, err := io.ReadAll(r)
		mustOK(t, err)
		mustOK(t, r.Close())
		mustOK(t, os.WriteFile(filepath.Join(d, f.Name), b, 0600))
	}
	state := prev
	for _, comp := range []string{"ara", "ara-edge", "ara-engine", "ara-control"} {
		for _, arch := range []string{"amd64", "arm64", "armhf"} {
			name := comp + "_" + version + "_" + arch + ".deb"
			data := fileBytes(t, filepath.Join(d, name))
			sel := update.Selector{OS: "linux", Arch: arch, Component: comp, Channel: "stable", CoreAPI: 1, SchemaVer: 1}
			target, next, err := update.VerifyTUF(d, anchor, sel, data, state, at)
			if err != nil {
				return state, err
			}
			if target.Version != version || target.URL != name || target.Length != int64(len(data)) {
				t.Fatal("incorrect target")
			}
			state = next
		}
	}
	return state, nil
}

func TestChannelLongGapAndNextRelease(t *testing.T) {
	k := testRoles(t)
	a := []string{update.AnchorPubKey(k)}
	source, out := t.TempDir(), t.TempDir()
	testBase(t, source, "0.1.4", k, 4)
	t0 := time.Now().UTC()
	stable := filepath.Join(out, "stable.zip")
	publish := func(now time.Time) { t.Helper(); mustOK(t, refreshChannel(source, out, a, k.TS, now)) }
	publish(t0)
	first, err := verifyZip(t, stable, "0.1.4", a, update.RepoState{}, t0)
	mustOK(t, err)
	month := t0.AddDate(0, 0, 32)
	if _, err := verifyZip(t, stable, "0.1.4", a, first, month); err == nil || !strings.Contains(err.Error(), "timestamp expired") {
		t.Fatalf("accepted stale ZIP: %v", err)
	}
	publish(month)
	prior, err := verifyZip(t, stable, "0.1.4", a, first, month)
	mustOK(t, err)
	if prior.RoleVersions["timestamp"] <= first.RoleVersions["timestamp"] {
		t.Fatal("timestamp did not advance")
	}
	for _, role := range []string{"root", "targets", "snapshot"} {
		if prior.RoleVersions[role] != 4 {
			t.Fatal("offline role changed")
		}
	}
	frozen := fileBytes(t, stable)
	publish(month.Add(time.Minute))
	if !bytes.Equal(frozen, fileBytes(t, stable)) {
		t.Fatal("renewal not idempotent within slot")
	}
	if refreshChannel(source, out, a, k.TS, t0) == nil {
		t.Fatal("publisher clock rollback accepted")
	}
	testBase(t, source, "0.1.5", k, 5)
	after := t0.AddDate(0, 0, 65)
	publish(after)
	next, err := verifyZip(t, stable, "0.1.5", a, prior, after)
	mustOK(t, err)
	pin := filepath.Join(out, "ARA-VPN-0.1.4.zip")
	if _, err := verifyZip(t, pin, "0.1.4", a, update.RepoState{}, after); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyZip(t, pin, "0.1.4", a, next, after); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("rollback allowed: %v", err)
	}
	testBase(t, source, "0.1.10", k, 6)
	publish(t0.AddDate(0, 0, 100))
	_, err = verifyZip(t, stable, "0.1.10", a, next, t0.AddDate(0, 0, 100))
	mustOK(t, err)
	mustOK(t, os.Rename(filepath.Join(source, "0.1.10"), filepath.Join(source, ".retired")))
	if refreshChannel(source, out, a, k.TS, after.AddDate(0, 0, 40)) == nil {
		t.Fatal("stable regressed after removal")
	}
}

func TestChannelPreservesPublishedZipOnFailure(t *testing.T) {
	k, bad := testRoles(t), testRoles(t)
	a := []string{update.AnchorPubKey(k)}
	source, out := t.TempDir(), t.TempDir()
	testBase(t, source, "0.1.4", k, 4)
	now := time.Now().UTC()
	stable := filepath.Join(out, "stable.zip")
	mustOK(t, refreshChannel(source, out, a, k.TS, now))
	good := fileBytes(t, stable)
	reject := func(err error) {
		t.Helper()
		if err == nil || !bytes.Equal(good, fileBytes(t, stable)) {
			t.Fatal("invalid renewal changed published ZIP or failed open")
		}
	}
	reject(refreshChannel(source, out, a, bad.TS, now))
	reject(refreshChannel(source, out, []string{update.AnchorPubKey(bad)}, k.TS, now))
	reject(refreshChannel(source, out, a, k.TS, now.AddDate(0, 0, 181)))
	for _, name := range []string{"root.json", "snapshot.json", "targets.json", "ara-edge_0.1.4_armhf.deb"} {
		path := filepath.Join(source, "0.1.4", name)
		data := fileBytes(t, path)
		mustOK(t, os.WriteFile(path, []byte("corrupt"), 0600))
		reject(refreshChannel(source, out, a, k.TS, now.Add(8*time.Hour)))
		mustOK(t, os.WriteFile(path, data, 0600))
	}
	testBase(t, source, "0.1.5", k, 4)
	reject(refreshChannel(source, out, a, k.TS, now))
	testBase(t, source, "0.1.5", k, 5)
	mustOK(t, os.Remove(filepath.Join(source, "0.1.5", "ara_0.1.5_amd64.deb")))
	reject(refreshChannel(source, out, a, k.TS, now))
}

func TestChannelRejectsLegacyExpiryAndReusedKeys(t *testing.T) {
	k := testRoles(t)
	a := []string{update.AnchorPubKey(k)}
	d := t.TempDir()
	mustOK(t, update.BuildTUFRepo(d, k, 3, 365*24*time.Hour, 24*time.Hour))
	if _, err := update.RenewTimestamp(d, a, k.TS, time.Now()); err == nil || !strings.Contains(err.Error(), "legacy") {
		t.Fatalf("old one-day snapshot not rejected: %v", err)
	}
	if update.BuildReleaseTUF(d, k, 214749) == nil {
		t.Fatal("unsafe 32-bit generation")
	}
	k.TSKey = k.RootKey
	k.TS = k.Root
	if update.BuildReleaseTUF(d, k, 4) == nil {
		t.Fatal("shared signing key allowed")
	}
}
