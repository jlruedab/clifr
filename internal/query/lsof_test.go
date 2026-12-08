package query

import (
	"fmt"
	"strings"
	"testing"

	"clifr/internal/store"
	"clifr/internal/testrec"
)

// TestPacketNode: a packet socket's recorded name is split as lsof prints
// it, the protocol in NODE; other rows are left alone.
func TestPacketNode(t *testing.T) {
	x := LsofRow{Type: "pack", Node: "66705", Name: "ARP type=SOCK_DGRAM"}
	packetNode(&x)
	if x.Node != "ARP" || x.Name != "type=SOCK_DGRAM" {
		t.Errorf("pack: %q %q", x.Node, x.Name)
	}
	y := LsofRow{Type: "unix", Node: "7", Name: "/run/x type=STREAM (LISTEN)"}
	packetNode(&y)
	if y.Node != "7" || y.Name != "/run/x type=STREAM (LISTEN)" {
		t.Errorf("unix changed: %q %q", y.Node, y.Name)
	}
}

// TestLsofAddr: lsof 4.99's addresses (2026-12-01, desktop): an IPv4-mapped
// peer of a dual-stack socket (GSConnect) prints as IPv4, as netstat does;
// ss keeps [::ffff:...].
func TestLsofAddr(t *testing.T) {
	for _, c := range []struct {
		addr string
		port int
		want string
	}{
		{"192.168.1.12", 1716, "192.168.1.12:1716"},
		{"::ffff:192.168.1.12", 1716, "192.168.1.12:1716"},
		{"::ffff:0.0.0.0", 0, "*:*"},
		{"::", 1716, "*:1716"},
		{"fe80::1", 22, "[fe80::1]:22"},
	} {
		if got := lsofAddr(c.addr, c.port); got != c.want {
			t.Errorf("%s %d: %q, want %q", c.addr, c.port, got, c.want)
		}
	}
	if got := inetName("tcp", "::ffff:192.168.1.12", 1716, "::ffff:192.168.1.8", 40736, 1); got != "192.168.1.12:1716->192.168.1.8:40736 (ESTABLISHED)" {
		t.Errorf("inetName: %q", got)
	}
}

// TestLsofLocks: lsof's lock letters from /proc/locks, by pid and inode.
func TestLsofLocks(t *testing.T) {
	var snaps []store.SnapshotRow
	for i, l := range []string{
		"FLOCK  ADVISORY  WRITE 10 fd:00:100 0 EOF",                // whole file: W
		"POSIX  ADVISORY  READ 11 fd:00:101 20 29",                 // part: r
		"POSIX  ADVISORY  WRITE 12 fd:00:102 0 2147483647",         // lsof's OFFSET_MAX: W
		"OFDLCK ADVISORY  WRITE -1 fd:00:103 0 EOF\t/x\t0\t13\tpy", // OFD: never
		"-> POSIX  ADVISORY  WRITE 14 fd:00:104 0 EOF",             // blocked: never
		"POSIX  ADVISORY  WRITE 15 fd:00:105 0 9",                  // w, then
		"POSIX  ADVISORY  READ 15 fd:00:105 10 19",                 // r: the later first line wins
		"POSIX  ADVISORY  WRITE 15 fd:00:105 20 29",                // a repeated type changes nothing
	} {
		snaps = append(snaps, store.SnapshotRow{TS: 1000, Source: "locks", Key: fmt.Sprint(i), Pos: i, Full: true, Line: l})
	}
	db := testrec.Open(t, []string{"page_kb", "4"}, &store.Batch{Sample: store.Sample{TS: 1000}, Snapshots: snaps})
	rows := []LsofRow{
		{PID: 10, FD: "3u", Node: "100"}, {PID: 99, FD: "3u", Node: "100"}, // the taker only
		{PID: 11, FD: "4r", Node: "101"}, {PID: 12, FD: "5u", Node: "102"},
		{PID: 13, FD: "6u", Node: "103"}, {PID: 14, FD: "7u", Node: "104"},
		{PID: 15, FD: "8u", Node: "105"}, {PID: 10, FD: "9u", Node: "100", SockInode: 100}, // a socket
	}
	lsofLocks(db, 1000, rows)
	var got []string
	for _, r := range rows {
		got = append(got, r.FD+r.Lock)
	}
	if want := "3uW 3u 4rr 5uW 6u 7u 8ur 9u"; strings.Join(got, " ") != want {
		t.Errorf("got %s, want %s", strings.Join(got, " "), want)
	}
	var sb strings.Builder
	PrintLsof(&sb, rows[:2], false)
	if want := "COMMAND     PID USER    FD     TYPE NODE NAME\n" +
		"             10         3uW          100 \n" +
		"             99         3u           100 \n"; sb.String() != want {
		t.Errorf("print: got\n%q\nwant\n%q", sb.String(), want)
	}
}
