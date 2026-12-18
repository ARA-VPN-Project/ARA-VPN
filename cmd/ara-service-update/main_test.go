package main

import "testing"

func TestLegacyUpdater(t *testing.T) {
	for path, want := range map[string]bool{"/usr/bin/ara (deleted)": true, "/usr/bin/ara": true, "/usr/bin/apt": false, "/usr/bin/ara-edge": false, "/tmp/ara": false} {
		if legacyUpdater("57", func(p string) (string, error) {
			if p != "/proc/57/exe" {
				t.Fatal(p)
			}
			return path, nil
		}) != want {
			t.Error(path)
		}
	}
}
