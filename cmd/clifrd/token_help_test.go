package main

import (
	"os"
	"testing"
)

// TestTokenHelp: clifrd token --help prints the help and succeeds (the man
// page is built from it under set -e).
func TestTokenHelp(t *testing.T) {
	saved := os.Stdout
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer devnull.Close()
	os.Stdout = devnull
	defer func() { os.Stdout = saved }()
	for _, h := range []string{"--help", "-help", "-h"} {
		if err := tokenCmd([]string{h}); err != nil {
			t.Errorf("token %s: %v", h, err)
		}
	}
}
