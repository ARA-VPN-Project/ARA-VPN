package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aravpn/internal/service"
)

func TestUpdateRootPath(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "local.keys")
	packaged := filepath.Join(dir, "packaged.keys")
	custom := filepath.Join(dir, "custom.keys")
	empty := ""
	for _, tt := range []struct {
		name     string
		explicit *string
		release  bool
		want     string
	}{
		{"release without local file", nil, true, packaged},
		{"offline repository", nil, false, ""},
		{"explicit offline", &custom, false, custom},
		{"explicit missing", &custom, true, custom},
		{"explicit missing local", &local, true, local},
		{"explicit empty", &empty, true, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := updateRootPath(tt.explicit, tt.release, local, packaged); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}

	if err := os.Symlink(custom, local); err != nil {
		t.Fatal(err)
	}
	checkLocal := func(wantErr bool) {
		t.Helper()
		path := updateRootPath(nil, true, local, packaged)
		if path != local {
			t.Fatalf("operator path ignored, got %q", path)
		}
		if _, err := service.LoadTrustedRoots(path); (err != nil) != wantErr {
			t.Fatalf("load error = %v, want error %v", err, wantErr)
		}
	}
	checkLocal(true) // dangling symlink
	if err := os.WriteFile(custom, []byte(strings.Repeat("12", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	checkLocal(false) // operator-managed symlink
	if err := os.Remove(local); err != nil {
		t.Fatal(err)
	}
	for _, contents := range []string{"", "broken", strings.Repeat("34", 32)} {
		if err := os.WriteFile(local, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		checkLocal(len(contents) != 64)
		if got := updateRootPath(&custom, true, local, packaged); got != custom {
			t.Fatalf("explicit override ignored, got %q", got)
		}
	}
}

func TestDebianUpdateRoot(t *testing.T) {
	// Pinned from the signed v0.1.4 RELEASE-SHA256SUMS. Changing bootstrap
	// trust requires an explicit review of compatibility with older clients.
	const want = "68fb8d67e83cb6246484cc9db113dad7f566f932b5ad475640080c642131eb22"
	path := filepath.Join("..", "..", "deploy", "debian", "update-root.keys")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("missing or non-regular release anchor: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(b)) != want {
		t.Fatal("packaged root differs from the signed release anchor")
	}
	if keys, err := service.LoadTrustedRoots(path); err != nil || len(keys) != 1 || len(keys[0]) != 64 {
		t.Fatalf("expected a single Ed25519 public key: %v", err)
	}
}
