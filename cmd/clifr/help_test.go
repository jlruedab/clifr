package main

import (
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// clifr help diff and diff's error name exactly the tools that take diff
// (diff: true); the page's per-command notes are checked by eye.
func TestDiffHelp(t *testing.T) {
	var names []string
	for _, tl := range tools {
		if tl.diff {
			names = append(names, tl.name)
		}
	}
	listed := strings.Split(diffCommands, ", ")
	sort.Strings(names)
	sort.Strings(listed)
	if strings.Join(names, ",") != strings.Join(listed, ",") {
		t.Errorf("diffCommands = %v; tools with diff: %v", listed, names)
	}
	if err := helpTool("diff"); err != nil {
		t.Errorf("help diff: %v", err)
	}
}

// TestMainHelpCommands: clifr --help's "Supported commands" names every
// command (who and w were missing from it once).
func TestMainHelpCommands(t *testing.T) {
	_, list, _ := strings.Cut(mainHelp, "Supported commands:")
	list, _, _ = strings.Cut(list, "Run \"clifr help COMMAND\"")
	listed := map[string]bool{}
	for _, f := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '(' }) {
		listed[f] = true
	}
	for name := range tools {
		if !listed[name] {
			t.Errorf("clifr --help does not list %q", name)
		}
	}
}

// TestSubcommandHelp: --help with a subcommand prints help and runs nothing
// ("clifr verify --help" ran the whole verification once), as does
// "clifr help SUBCOMMAND". The data directory does not exist: a subcommand
// that ran would fail to open it.
func TestSubcommandHelp(t *testing.T) {
	t.Setenv("CLIFR_DATA_DIR", filepath.Join(t.TempDir(), "none"))
	for _, args := range [][]string{
		{"verify", "--help"}, {"verify", "-h"}, {"--help", "verify"}, {"verify", "--integrity", "--help"},
		{"info", "--help"}, {"stats", "--help"}, {"export", "samples", "--help"}, {"tui", "--help"},
		{"help", "verify"}, {"help", "info"}, {"help", "export"}, {"help", "tui"},
	} {
		out, err := capture(t, args...)
		if err != nil || !strings.Contains(out, "clifr verify") {
			t.Errorf("%q: err %v, output %.60q; want the main help", args, err, out)
		}
	}
	out, err := capture(t, "diff", "--help")
	if err != nil || !strings.HasPrefix(out, "diff: ") {
		t.Errorf("diff --help: err %v, output %.60q; want diff's help", err, out)
	}
}
