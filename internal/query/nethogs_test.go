package query

import (
	"bytes"
	"strings"
	"testing"

	"clifr/internal/store"
	"clifr/internal/testrec"
)

func nethogsRec(t *testing.T) (*store.DB, int64) {
	base := int64(1_700_000_000_000)
	proc := func(id int64, pid, uid int, comm, cmd string, argv0 int) store.ProcRow {
		return store.ProcRow{ID: id, StartTime: 5000 + int64(pid), PID: pid, PPID: 1, UID: uid, RUID: uid, Comm: comm,
			Cmdline: cmd, Argv0Len: argv0, FirstSeen: base, Source: "sample"}
	}
	net := func(ts int64, pid int32, dev string, fam uint8, tb, rb, ts2, rs int64) store.ProcNet {
		start := int64(0)
		if pid != 0 {
			start = 5000 + int64(pid)
		}
		return store.ProcNet{TS: ts, PID: pid, StartTime: start, IfName: store.NameOf(dev), Family: fam,
			TxBytes: tb, RxBytes: rb, TxSegs: ts2, RxSegs: rs}
	}
	link := func(idx, typ int, name string) store.LinkRow {
		return store.LinkRow{TS: base, Index: idx, Type: typ, Name: name}
	}
	db := testrec.Open(t, []string{"tcp_traffic", "sample"},
		&store.Batch{Sample: store.Sample{TS: base}, Stats: []store.StatRow{{TS: base, Source: "tcp_traffic_reads", Events: 1}},
			ProcInserts: []store.ProcRow{
				proc(1, 100, 1000, "ssh", "/usr/bin/ssh -p 22 host", 12),
				proc(2, 200, 0, "python3", "python3 x.py", 7),
				proc(3, 300, 1000, "curl", "curl", 4)},
			Links: []store.LinkRow{link(1, 772, "lo"), link(2, 1, "eth0"), link(3, 65534, "tun0")},
			Snapshots: []store.SnapshotRow{
				{TS: base, Source: "passwd", Key: "0", Pos: 0, Full: true, Line: "0 root"},
				{TS: base, Source: "passwd", Key: "1000", Pos: 1, Full: true, Line: "1000 averylongname"}}},
		&store.Batch{Sample: store.Sample{TS: base + 10_000}, Stats: []store.StatRow{{TS: base + 10_000, Source: "tcp_traffic_reads", Events: 1}}, ProcNet: []store.ProcNet{
			net(base+10_000, 0, "eth0", 4, 0, 100, 0, 1),
			net(base+10_000, 100, "eth0", 4, 1000, 0, 10, 5),
			net(base+10_000, 200, "lo", 4, 500, 500, 5, 5)}},
		&store.Batch{Sample: store.Sample{TS: base + 20_000}, Stats: []store.StatRow{{TS: base + 20_000, Source: "tcp_traffic_reads", Events: 0}}, ProcNet: []store.ProcNet{
			net(base+20_000, 200, "tun0", 6, 100, 0, 1, 0),
			net(base+20_000, 300, "eth0", 6, 0, 0, 0, 1)}},
		&store.Batch{Sample: store.Sample{TS: base + 80_000}, Stats: []store.StatRow{{TS: base + 80_000, Source: "tcp_traffic_reads", Events: 0}}},
		&store.Batch{Sample: store.Sample{TS: base + 90_000}, Stats: []store.StatRow{{TS: base + 90_000, Source: "tcp_traffic_reads", Events: 1}}})
	if _, err := LoadUsers(db, base+90_000); err != nil {
		t.Fatal(err)
	}
	return db, base
}

// TestNethogsUnread: bounds at samples where clifrd did not read the
// counters (spaced-out reads), and the longest time between two reads.
func TestNethogsUnread(t *testing.T) {
	db, base := nethogsRec(t)
	ts := []int64{base, base + 10_000, base + 20_000, base + 80_000, base + 90_000}
	if n, gap := NethogsUnread(db, ts); n != 2 || gap != 80_000 {
		t.Errorf("all bounds: %d unread, gap %d; want 2, 80000", n, gap)
	}
	if n, gap := NethogsUnread(db, ts[:2]); n != 0 || gap != 0 {
		t.Errorf("read bounds: %d unread, gap %d; want 0, 0", n, gap)
	}
}

func nethogsTrace(t *testing.T, db *store.DB, ts []int64, o NethogsOpts) string {
	t.Helper()
	o.Trace = true
	s, err := Nethogs(db, ts, o)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	PrintNethogs(&b, s, o, ToolStyle{}, 80)
	return b.String()
}

// TestNethogs: which processes a refresh lists and their values. Sizes are
// payload + headers a segment: 66 for IPv4 on Ethernet, 72 for IPv6 on a
// device without a link header (tun0).
func TestNethogs(t *testing.T) {
	db, base := nethogsRec(t)
	ts := []int64{base, base + 10_000, base + 20_000, base + 80_000, base + 90_000}
	// kB/s: ssh 1660 B and 330 B in 10 s; unknown TCP 166 B received; python3's
	// loopback traffic is not watched without -a. curl: a pure ACK (86 B)
	// received at +20 s, the newest process: before python3 among equals. At
	// +80 s ssh was idle since +10 s, but not yet CONNTIMEOUT (50 s) at the
	// previous refresh (+20 s); at +90 s all three are gone (idle 50 s at
	// +80 s). unknown TCP stays.
	want := "\nRefreshing:\nunknown TCP/0/0\t0\t0\n" +
		"\nRefreshing:\n/usr/bin/ssh/100/1000\t0.162109\t0.0322266\nunknown TCP/0/0\t0\t0.0162109\n" +
		"\nRefreshing:\ncurl/300/1000\t0\t0.00839844\npython3/200/0\t0.0167969\t0\n/usr/bin/ssh/100/1000\t0\t0\nunknown TCP/0/0\t0\t0\n" +
		"\nRefreshing:\ncurl/300/1000\t0\t0\npython3/200/0\t0\t0\n/usr/bin/ssh/100/1000\t0\t0\nunknown TCP/0/0\t0\t0\n" +
		"\nRefreshing:\nunknown TCP/0/0\t0\t0\n"
	if got := nethogsTrace(t, db, ts, NethogsOpts{}); got != want {
		t.Errorf("kB/s:\n%s\nwant:\n%s", got, want)
	}
	// Total bytes, -a (loopback: 500 + 5 x 66), -s, -l, -P 100: python3 and
	// curl go to unknown TCP.
	want = "\nRefreshing:\nunknown TCP/0/0\t0\t0\n" +
		"\nRefreshing:\n/usr/bin/ssh -p 22 host/100/1000\t1660\t330\nunknown TCP/0/0\t830\t996\n" +
		"\nRefreshing:\n/usr/bin/ssh -p 22 host/100/1000\t1660\t330\nunknown TCP/0/0\t1002\t1082\n"
	if got := nethogsTrace(t, db, ts[:3], NethogsOpts{Mode: 2, All: true, SortSent: true, Cmdline: true, PIDs: []int{100}}); got != want {
		t.Errorf("bytes -a -s -l -P:\n%s\nwant:\n%s", got, want)
	}
	// A device named: tun0 only.
	want = "\nRefreshing:\nunknown TCP/0/0\t0\t0\n" +
		"\nRefreshing:\nunknown TCP/0/0\t0\t0\n" +
		"\nRefreshing:\npython3/200/0\t172\t0\nunknown TCP/0/0\t0\t0\n"
	if got := nethogsTrace(t, db, ts[:3], NethogsOpts{Mode: 2, Devices: []string{"tun0"}}); got != want {
		t.Errorf("tun0:\n%s\nwant:\n%s", got, want)
	}
}

// TestNethogsScreen: the screen's layout (show_ncurses, Line::show): the
// columns at curses' positions, a user name of 8 or more cut to 6 + "..",
// the DEV column as wide as the longest device (5 to 15; always 5 in 0.8.6
// and 0.8.7, where a longer name runs into SENT), the unit on every line.
func TestNethogsScreen(t *testing.T) {
	s := NethogsScreen{Lines: []NethogsLine{
		{PID: 4242, User: "averylongname", Program: "/usr/lib/firefox/firefox", Args: "-contentproc -isForBrowser", hasArgs: true,
			Dev: "wlp0s20f3", Sent: 3.944, Received: 243.529},
		{PID: 77, User: "root", Program: "sshd", Args: "", hasArgs: true, Dev: "eth0", Sent: 0.5, Received: 0.25},
		{Program: nethogsUnknown, User: "root"}}}
	for _, c := range []struct {
		name  string
		style string
		o     NethogsOpts
		want  string
	}{
		{"0.8.8", "", NethogsOpts{}, `NetHogs version 0.8.8-1

    PID USER     PROGRAM                DEV             SENT      RECEIVED
   4242 averyl.. /usr/lib/firefox/fi..  wlp0s20f3       3.944     243.529 kB/s
     77 root     sshd                   eth0            0.500       0.250 kB/s
      ? root     unknown TCP                            0.000       0.000 kB/s

  TOTAL                                                 4.444     243.779 kB/s
`},
		{"0.8.8 -l -b", "", NethogsOpts{Cmdline: true, Basename: true}, `NetHogs version 0.8.8-1

    PID USER     PROGRAM                DEV             SENT      RECEIVED
   4242 averyl.. firefox -contentpr..   wlp0s20f3       3.944     243.529 kB/s
     77 root     sshd                   eth0            0.500       0.250 kB/s
      ? root     unknown TCP                            0.000       0.000 kB/s

  TOTAL                                                 4.444     243.779 kB/s
`},
		{"0.8.6 MB", "0.8.6", NethogsOpts{Mode: 3}, `NetHogs version 0.8.6

    PID USER     PROGRAM                    DEV         SENT      RECEIVED
   4242 averyl.. /usr/lib/firefox/firefox   wlp0s2      3.944     243.529 MB
     77 root     sshd                       eth0        0.500       0.250 MB
      ? root     unknown TCP                            0.000       0.000 MB

  TOTAL                                                 4.444     243.779 MB
`},
	} {
		var b bytes.Buffer
		printNethogsScreen(&b, s, c.o, ToolStyle{Nethogs: c.style}, 80)
		if got := b.String(); got != c.want {
			t.Errorf("%s:\n%s\nwant:\n%s", c.name, got, c.want)
		}
	}
	// 0.8.5's column titles: one space less before SENT (Rocky 8, 2026-12-22).
	b0 := bytes.Buffer{}
	printNethogsScreen(&b0, NethogsScreen{}, NethogsOpts{}, ToolStyle{Nethogs: "0.8.5"}, 80)
	if want := "    PID USER     PROGRAM                    DEV        SENT      RECEIVED\n"; !strings.Contains(b0.String(), want) {
		t.Errorf("0.8.5 titles:\n%s", b0.String())
	}
	// 0.8.5: a name as long as the column or longer loses its first two
	// characters and its end.
	for _, c := range []struct{ prog, want string }{
		{"/usr/lib/firefox/firefox", "/usr/lib/firefox/firefox"},
		{"/usr/lib/firefox/firefox-", "..sr/lib/firefox/firefox-"},
		{"/usr/lib/firefox/firefox-bin", "..sr/lib/firefox/firefox-"},
	} {
		var cv nethogsCanvas
		nethogsProgram(&cv, 0, NethogsLine{Program: c.prog, Args: "x", hasArgs: true}, NethogsOpts{Cmdline: true}, 25, 85)
		if got := cv.String(80); got != c.want {
			t.Errorf("0.8.5 %q: %q, want %q", c.prog, got, c.want)
		}
	}
	for v, want := range map[string]int{"0.8.5": 85, "0.8.6-3": 86, "0.8.7-2": 87, "": 88, "0.8.8": 88} {
		if got := NethogsRelease(ToolStyle{Nethogs: v}); got != want {
			t.Errorf("release of %q: %d, want %d", v, got, want)
		}
	}
	var b bytes.Buffer
	printNethogsScreen(&b, s, NethogsOpts{}, ToolStyle{}, 61)
	if !strings.Contains(b.String(), "The terminal is too narrow!") {
		t.Errorf("61 columns: %q", b.String())
	}
}

// A process cannot forge another one's line with line breaks and tabs in its
// name or arguments.
func TestNethogsForgedLine(t *testing.T) {
	forged := "x\n/usr/sbin/sshd/1/0\t9\t9\ny"
	for _, st := range []ToolStyle{{}, {Nethogs: "0.8.5"}} {
		for _, o := range []NethogsOpts{{Trace: true, Mode: 2}, {Trace: true, Cmdline: true}, {}, {Cmdline: true}} {
			lines := func(name string) int {
				var sb strings.Builder
				PrintNethogs(&sb, []NethogsScreen{{Lines: []NethogsLine{{PID: 5, Program: name, Args: name, hasArgs: true}}}}, o, st, 200)
				return strings.Count(sb.String(), "\n")
			}
			if got, want := lines(forged), lines("x"); got != want {
				t.Errorf("%+v %+v: %d lines, want %d", st, o, got, want)
			}
		}
	}
}
