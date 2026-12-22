package main

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestManCommands: the man page (packaging/genman.sh) has a section for every
// command, and diff.
func TestManCommands(t *testing.T) {
	b, err := os.ReadFile("../../packaging/genman.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)for c in (.*?); do`).FindSubmatch(b)
	if m == nil {
		t.Fatal("no command loop in genman.sh")
	}
	got := strings.Fields(strings.ReplaceAll(string(m[1]), "\\", " "))
	want := append(slices.Clone(toolOrder), "diff")
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		var missing, extra []string
		for _, c := range want {
			if !slices.Contains(got, c) {
				missing = append(missing, c)
			}
		}
		for _, c := range got {
			if !slices.Contains(want, c) {
				extra = append(extra, c)
			}
		}
		t.Errorf("genman.sh's commands: missing %v, not commands %v", missing, extra)
	}
}
