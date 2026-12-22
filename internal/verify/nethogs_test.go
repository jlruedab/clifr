package verify

import (
	"reflect"
	"testing"
)

// nethogs 0.8.8's -t output (desktop, 2026-12-22), with its start-up lines.
func TestParseNethogsTrace(t *testing.T) {
	out := "Adding local address: 192.168.1.12\nEthernet link detected\n" +
		"\nRefreshing:\nunknown TCP/0/0\t0\t0\n" +
		"\nRefreshing:\nclaude/49359/1000\t396\t330\n/usr/lib/a b/c/7/0\t3.43588e+08\t1.5\n" +
		"192.168.1.12:35914-4.237.22.34:443/0/0\t240\t261\nunknown TCP/0/0\t10\t0\n" +
		"Unknown connection: 192.168.1.12:35914-4.237.22.34:443\n"
	got := parseNethogsTrace(out, 1)
	want := map[int]nethogsRow{
		49359: {"claude", "1000", 396, 330},
		7:     {"/usr/lib/a b/c", "0", 3.43588e+08, 1.5},
		0:     {"unknown TCP", "0", 250, 261},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	if parseNethogsTrace(out, 2) != nil {
		t.Error("a third refresh")
	}
}
