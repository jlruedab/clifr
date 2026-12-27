package query

import (
	"strings"
	"testing"
	"time"
)

// TestPrintUptimeGNU: GNU coreutils' uptime (openSUSE Leap 16.0, 9.6: the first
// line as printed there; the days' forms from its message strings).
func TestPrintUptimeGNU(t *testing.T) {
	saved := time.Local
	defer func() { time.Local = saved }()
	time.Local = time.UTC
	at := time.Date(2026, 12, 27, 10, 18, 58, 0, time.UTC).UnixMilli()
	one, two := 1, 2
	for _, c := range []struct {
		up    int64
		users *int
		v912  bool
		want  string
	}{
		{8 * 60, &two, true, " 10:18:58  up  0:08,  2 users,  load average: 0.15, 0.03, 0.01\n"},
		{86400 + 60, &two, true, " 10:18:58  up 1 day  0:01,  2 users,  load average: 0.15, 0.03, 0.01\n"},
		{23 * 60, &one, false, " 10:18:58  up   0:23,  1 user,  load average: 0.15, 0.03, 0.01\n"},
		{86400 + 3*3600, &two, false, " 10:18:58  up 1 day  3:00,  2 users,  load average: 0.15, 0.03, 0.01\n"},
		{12*86400 + 13*3600 + 60, nil, false, " 10:18:58  up 12 days 13:01,  load average: 0.15, 0.03, 0.01\n"},
	} {
		var b strings.Builder
		PrintUptimeGNU(&b, []UptimeRow{{TS: at, UptimeS: c.up, Users: c.users, Load1: 0.15, Load5: 0.03, Load15: 0.01}}, c.v912)
		if b.String() != c.want {
			t.Errorf("got  %q\nwant %q", b.String(), c.want)
		}
	}
}

// TestLastWtmpdb: wtmpdb 0.74.0's last on openSUSE Leap 16.0: a login open
// over a clean reboot, one over a reset, one still open, and (from an
// imported wtmp) a login of more than a day and long names.
func TestLastWtmpdb(t *testing.T) {
	saved := time.Local
	defer func() { time.Local = saved }()
	time.Local = time.UTC
	at := func(h, m, s int) int64 { return time.Date(2026, 12, 27, h, m, s, 0, time.UTC).UnixMilli() }
	const kernel, ip = "6.12.0-160000.42-default", "192.168.122.1"
	recs := BootRecords([]Boot{
		{BootMS: at(9, 55, 1), LastMS: at(10, 19, 14), Kernel: kernel},
		{BootMS: at(10, 19, 23), LastMS: at(10, 19, 35), Kernel: kernel, Crashed: true},
		{BootMS: at(10, 19, 40), LastMS: at(10, 19, 51), Kernel: kernel}})
	login := func(ms int64, pid int, line string) WtmpRec {
		return WtmpRec{Type: UtUserProcess, PID: pid, Line: line, User: "tester", Host: ip, TimeMS: ms}
	}
	recs = []WtmpRec{recs[0], login(at(10, 3, 37), 1, "pts/0"), {Type: UtDeadProcess, Line: "pts/0", TimeMS: at(10, 5, 17)},
		login(at(10, 19, 11), 2, "pts/0"), recs[1], recs[2], login(at(10, 19, 31), 3, "pts/0"),
		recs[3], login(at(10, 19, 48), 4, "pts/0"), login(at(10, 19, 50), 5, "?")} // 5: ssh without a terminal
	check := func(name string, recs []WtmpRec, o LastOptions, want string) {
		t.Helper()
		o.Wtmpdb = true
		now := at(10, 19, 51)
		var b strings.Builder
		PrintLast(&b, LastAt(recs, now, at(10, 19, 40), o, func(int) bool { return false }), recs[0].TimeMS, now, o)
		if got := strings.ReplaceAll(b.String(), "\n", "$\n"); got != want {
			t.Errorf("last %s:\n got:\n%s\nwant:\n%s", name, got, want)
		}
	}
	check("", recs, LastOptions{}, `tester   pts/0        192.168.122.1    Sun Dec 27 10:19 - still logged in$
reboot   system boot  6.12.0-160000.42 Sun Dec 27 10:19 - still running$
tester   pts/0        192.168.122.1    Sun Dec 27 10:19 - crash $
reboot   system boot  6.12.0-160000.42 Sun Dec 27 10:19 - crash $
tester   pts/0        192.168.122.1    Sun Dec 27 10:19 - 10:19  (00:00)$
tester   pts/0        192.168.122.1    Sun Dec 27 10:03 - 10:05  (00:01)$
reboot   system boot  6.12.0-160000.42 Sun Dec 27 09:55 - 10:19  (00:24)$
$
wtmpdb begins Sun Dec 27 09:55:01 2026$
`)
	check("-a -F", recs, LastOptions{HostLast: true, Full: true}, `tester   pts/0        Sun Dec 27 10:19:48 2026 - still logged in                       192.168.122.1$
reboot   system boot  Sun Dec 27 10:19:40 2026 - still running                         6.12.0-160000.42-default$
tester   pts/0        Sun Dec 27 10:19:31 2026 - crash                                 192.168.122.1$
reboot   system boot  Sun Dec 27 10:19:23 2026 - crash                                 6.12.0-160000.42-default$
tester   pts/0        Sun Dec 27 10:19:11 2026 - Sun Dec 27 10:19:14 2026  (00:00)     192.168.122.1$
tester   pts/0        Sun Dec 27 10:03:37 2026 - Sun Dec 27 10:05:17 2026  (00:01)     192.168.122.1$
reboot   system boot  Sun Dec 27 09:55:01 2026 - Sun Dec 27 10:19:14 2026  (00:24)     6.12.0-160000.42-default$
$
wtmpdb begins Sun Dec 27 09:55:01 2026$
`)
	check("-n 3", recs, LastOptions{Max: 3}, `tester   pts/0        192.168.122.1    Sun Dec 27 10:19 - still logged in$
reboot   system boot  6.12.0-160000.42 Sun Dec 27 10:19 - still running$
tester   pts/0        192.168.122.1    Sun Dec 27 10:19 - crash $
$
wtmpdb begins Sun Dec 27 10:19:31 2026$
`)
	d := func(day, h, m, s int) int64 { return time.Date(2026, 12, day, h, m, s, 0, time.UTC).UnixMilli() }
	old := []WtmpRec{
		{Type: UtUserProcess, Line: "pts/1", User: "bob", Host: "a-very-long-host-name.example.org", TimeMS: d(22, 0, 43, 20)},
		{Type: UtUserProcess, Line: "tty2", User: "averylongusername", TimeMS: d(22, 0, 45, 0)},
		{Type: UtDeadProcess, Line: "pts/1", TimeMS: d(23, 2, 44, 21)}}
	check("-F (days)", old, LastOptions{Full: true}, `averylon tty2                          Tue Dec 22 00:45:00 2026 - still logged in          $
bob      pts/1        a-very-long-host Tue Dec 22 00:43:20 2026 - Wed Dec 23 02:44:21 2026 (1+02:01)$
$
wtmpdb begins Tue Dec 22 00:43:20 2026$
`)
	check("-a (days)", old, LastOptions{HostLast: true}, `averylon tty2         Tue Dec 22 00:45 - still logged in    $
bob      pts/1        Tue Dec 22 00:43 - 02:44 (1+02:01)    a-very-long-host-name.example.org$
$
wtmpdb begins Tue Dec 22 00:43:20 2026$
`)
	check("-w", old, LastOptions{Wide: true}, `averylongusername tty2                          Tue Dec 22 00:45 - still logged in$
bob      pts/1        a-very-long-host-name.example.org Tue Dec 22 00:43 - 02:44 (1+02:01)$
$
wtmpdb begins Tue Dec 22 00:43:20 2026$
`)
	check("1", old, LastOptions{Names: []string{"1"}}, "$\nwtmpdb begins Tue Dec 22 00:43:20 2026$\n")
}

// TestWTumbleweed: procps 4.0.7's w on openSUSE Tumbleweed (2026-12-27): no
// terminal shown, IDLE since the later of the last read and the last write.
func TestWTumbleweed(t *testing.T) {
	const now = 1798369656 // the tty2 login: read at ...487, written at ...519
	s := &Sessions{HaveLogind: true, TTY: map[string]TTYInfo{"tty2": {AtimeMS: 1798369487_000, TTYNr: 4<<8 | 2, CtimeUS: 1798369519_000000}},
		Logind: []UtmpEntry{{User: "tester", UID: 1000, TTY: "tty2", Class: "user", Leader: 1454, TimeMS: 1798369519_000}}}
	procs := []wProc{{pid: 1454, tty: 4<<8 | 2, tpgid: 1457, pgrp: 1454, cmd4: "login"},
		{pid: 1457, ppid: 1454, tty: 4<<8 | 2, euid: 1000, ruid: 1000, tpgid: 1457, pgrp: 1457, start: 1, cmd4: "-bash"}}
	for _, c := range []struct {
		style, tty string
		idle       int64
	}{{"opensuse-tumbleweed", "        ", 137}, {"opensuse-leap-16", "tty2    ", 169}} {
		st := Styles[c.style]
		o := WOptions{NoHeader: true, NoTTY: st.WNoTTY, IdleWrites: st.WIdleWrites}
		lines := wLines(s, procs, now*1000, false, o)
		if len(lines) != 1 || lines[0].IdleS != c.idle {
			t.Fatalf("%s: %+v, want idle %d", c.style, lines, c.idle)
		}
		var b strings.Builder
		PrintW(&b, &WReport{Lines: lines, Now: now * 1000}, o)
		if want := "tester   " + c.tty + " "; !strings.HasPrefix(b.String(), want) || !strings.HasSuffix(b.String(), "-bash\n") {
			t.Errorf("%s: %q", c.style, b.String())
		}
	}
}

// TestNetstatStats314: net-tools after 2.10: Forwarding is found (and not
// printed), the checksum and Udp6 buffer counters have sentences.
func TestNetstatStats314(t *testing.T) {
	v4, v6 := sections314()
	for _, c := range []struct {
		sections map[string]statSection
		title    string
		name     string
		old, now string
	}{
		{v4, "Ip", "Forwarding", "    Forwarding: 2\n", ""},
		{v4, "Udp", "InCsumErrors", "    InCsumErrors: 2\n", "    2 packets with invalid checksum\n"},
		{v6, "Udp6", "Udp6SndbufErrors", "    Udp6SndbufErrors: 2\n", "    2 send buffer errors\n"},
	} {
		old := statSections
		if c.title == "Udp6" {
			old = stat6Sections
		}
		for want, sec := range map[string]map[string]statSection{c.old: old, c.now: c.sections} {
			var b strings.Builder
			p := statPrinter{w: &b, shown: func(string) bool { return true }}
			p.section(sec, c.title)
			p.value(c.name, 2)
			if got := strings.TrimPrefix(b.String(), c.title+":\n"); got != want {
				t.Errorf("%s %s: %q, want %q", c.title, c.name, got, want)
			}
		}
	}
}
