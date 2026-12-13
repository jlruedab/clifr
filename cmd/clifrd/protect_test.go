package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestProtectConfig: what clifrd unprotect takes from clifrd.yml; without
// the setting, protection is on.
func TestProtectConfig(t *testing.T) {
	for _, c := range []struct {
		yml, dir string
		on       bool
	}{
		{"", defaultDataDir, true},
		{"data_dir: /srv/clifr\n", "/srv/clifr", true},
		{"protect_files: false\n", defaultDataDir, false},
		{"data_dir: /srv/clifr\nprotect_files: true\n", "/srv/clifr", true},
	} {
		p := filepath.Join(t.TempDir(), "clifrd.yml")
		os.WriteFile(p, []byte(c.yml), 0o644)
		if dir, on := protectConfig(p); dir != c.dir || on != c.on {
			t.Errorf("%q: %s %v, want %s %v", c.yml, dir, on, c.dir, c.on)
		}
	}
	if dir, on := protectConfig(filepath.Join(t.TempDir(), "none.yml")); dir != defaultDataDir || !on {
		t.Errorf("no file: %s %v", dir, on)
	}
}
