package query

import (
	"bytes"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// whoGolden reads a reference file: "NOW sec", a version line, then
// "=== LOCALE|OPTIONS" sections.
func whoGolden(t *testing.T, path string) (now int64, cases [][3]string) {
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, sec := range strings.Split(string(data), "=== ")[1:] {
		head, body, _ := strings.Cut(sec, "\n")
		loc, o, _ := strings.Cut(head, "|")
		cases = append(cases, [3]string{loc, o, body})
	}
	f := strings.Fields(string(data))
	now, _ = strconv.ParseInt(f[1], 10, 64)
	return now, cases
}

func whoOpts(loc, flags string, uutils bool) WhoOptions {
	var o WhoOptions
	for _, f := range strings.Fields(flags) {
		for _, c := range f[1:] {
			switch c {
			case 'a':
				o.All = true
			case 'b':
				o.Boot = true
			case 'd':
				o.Dead = true
			case 'H':
				o.Heading = true
			case 'l':
				o.Login = true
			case 'p':
				o.Process = true
			case 'q':
				o.Count = true
			case 'r':
				o.RunLevel = true
			case 's':
				o.Short = true
			case 't':
				o.Time = true
			case 'T':
				o.Mesg = true
			case 'u':
				o.Users = true
			}
		}
	}
	o.ISO = loc != "C"
	o.UID = uutils
	return o
}

// TestWhoGNU: GNU who 8.30/8.32 on a utmp with every record type.
func TestWhoGNU(t *testing.T) {
	saved := time.Local
	defer func() { time.Local = saved }()
	time.Local = time.UTC
	now, cases := whoGolden(t, "testdata/who/gnu-8.32.txt")
	lines, err := os.ReadFile("testdata/who/utmp-lines.txt")
	if err != nil {
		t.Fatal(err)
	}
	s := &Sessions{Source: "utmp"}
	tty := map[string][2]int64{"tty7": {now - 30, 0o620}, "tty8": {now - 7500, 0o600}, "ttyS9": {now - 3*86400, 0o620}}
	for _, l := range strings.Split(strings.TrimRight(string(lines), "\n"), "\n") {
		e, ok := parseUtmpLine(l)
		if !ok {
			t.Fatalf("bad line %q", l)
		}
		if v, ok := tty[e.Line]; ok {
			e.TTYAtimeMS, e.TTYMode = v[0]*1000+999, int(v[1])
		}
		s.Entries = append(s.Entries, e)
	}
	for _, c := range cases {
		var b bytes.Buffer
		PrintWho(&b, s, whoOpts(c[0], c[1], false), now*1000+500, func(pid int) bool { return pid == 1 })
		if b.String() != c[2] {
			t.Errorf("LC_ALL=%s who %s:\n got:\n%s\nwant:\n%s", c[0], c[1], b.String(), c[2])
		}
	}
}

// TestWhoUutils: Ubuntu 26.04's who from logind's sessions.
func TestWhoUutils(t *testing.T) {
	saved := time.Local
	defer func() { time.Local = saved }()
	time.Local = time.FixedZone("ACDT", 37800)
	now, cases := whoGolden(t, "testdata/who/uutils-0.10.0.txt")
	data, err := os.ReadFile("testdata/who/uutils-logind.txt")
	if err != nil {
		t.Fatal(err)
	}
	s := &Sessions{Source: "logind"}
	var boot int64
	tty := map[string][2]int64{}
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		switch {
		case strings.HasPrefix(l, "BOOT "):
			boot, _ = strconv.ParseInt(l[5:], 10, 64)
		case strings.HasPrefix(l, "TTY "):
			f := strings.Split(l[4:], "\t")
			at, _ := strconv.ParseInt(f[1], 10, 64)
			mode, _ := strconv.ParseInt(f[2], 8, 64)
			tty[f[0]] = [2]int64{at, mode}
		case strings.HasPrefix(l, "ID="):
			s.Logind = append(s.Logind, parseLogindLine(l))
		}
	}
	s.Entries = uutilsRecords(s.Logind, boot)
	for i := range s.Entries {
		if v, ok := tty[s.Entries[i].Line]; ok {
			s.Entries[i].TTYAtimeMS, s.Entries[i].TTYMode = v[0], int(v[1])
		}
	}
	for _, c := range cases {
		var b bytes.Buffer
		PrintWho(&b, s, whoOpts(c[0], c[1], true), now*1000, nil)
		if b.String() != c[2] {
			t.Errorf("LC_ALL=%s who %s:\n got:\n%s\nwant:\n%s", c[0], c[1], b.String(), c[2])
		}
	}
}

func TestWhoISO(t *testing.T) {
	for _, c := range []struct {
		env          map[string]string
		gnu, uutils_ bool
	}{
		{map[string]string{}, false, true},
		{map[string]string{"LANG": "en_US.UTF-8"}, true, true},
		{map[string]string{"LANG": "C"}, false, false},
		{map[string]string{"LC_ALL": "POSIX", "LANG": "en_US.UTF-8"}, false, true},
		{map[string]string{"LC_TIME": "C.UTF-8"}, true, true},
	} {
		for _, k := range []string{"LC_ALL", "LC_TIME", "LANG"} {
			if v, ok := c.env[k]; ok {
				t.Setenv(k, v)
			} else {
				t.Setenv(k, "")
				os.Unsetenv(k)
			}
		}
		if g, u := WhoISO(false), WhoISO(true); g != c.gnu || u != c.uutils_ {
			t.Errorf("%v: gnu %v uutils %v, want %v %v", c.env, g, u, c.gnu, c.uutils_)
		}
	}
}

// gnuLogind reads gnu-9.7-logind-state.txt: the recorded state at each NOW.
func gnuLogind(t *testing.T, at int64) (s *Sessions, boot int64) {
	data, err := os.ReadFile("testdata/who/gnu-9.7-logind-state.txt")
	if err != nil {
		t.Fatal(err)
	}
	s = &Sessions{Source: "logind", GNU: true, TTY: map[string]TTYInfo{}}
	in := false
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		switch {
		case strings.HasPrefix(l, "AT "):
			in = l[3:] == strconv.FormatInt(at, 10)
		case !in:
		case strings.HasPrefix(l, "BOOT "):
			boot, _ = strconv.ParseInt(l[5:], 10, 64)
		case strings.HasPrefix(l, "ID="):
			s.Logind = append(s.Logind, parseLogindLine(l))
		case strings.HasPrefix(l, "TTY "):
			name, ti := parseTTYLine(l[4:])
			s.TTY[name] = ti
		}
	}
	if len(s.Logind) == 0 {
		t.Fatalf("no state at %d", at)
	}
	return s, boot
}

// TestWhoGNULogind: Debian 13's who (coreutils 9.7), which reads logind and
// guesses ssh sessions' terminals; in the second capture two sessions'
// leaders are gone and who leaves them out.
func TestWhoGNULogind(t *testing.T) {
	saved := time.Local
	defer func() { time.Local = saved }()
	time.Local = time.UTC
	for _, f := range []struct {
		path string
		gone map[int]bool
	}{{"testdata/who/gnu-9.7-logind-2.txt", nil}, {"testdata/who/gnu-9.7-logind-4.txt", map[int]bool{1310: true, 1383: true}}} {
		now, cases := whoGolden(t, f.path)
		s, boot := gnuLogind(t, now)
		s.gnuRecords(boot)
		s.setTTYs()
		if s.NoPtys || len(cases) != 30 {
			t.Errorf("%s: NoPtys %v, %d cases", f.path, s.NoPtys, len(cases))
		}
		for _, c := range cases {
			var b bytes.Buffer
			PrintWho(&b, s, whoOpts(c[0], c[1], false), now*1000, func(pid int) bool { return !f.gone[pid] })
			if b.String() != c[2] {
				t.Errorf("%s: LC_ALL=%s who %s:\n got:\n%s\nwant:\n%s", f.path, c[0], c[1], b.String(), c[2])
			}
		}
	}
}

// TestGNURecords: the cases the captures do not have, from gnulib's
// read_utmp_from_systemd: a seat with a terminal, x11, web, a remote user,
// and a recording without the ptys.
func TestGNURecords(t *testing.T) {
	s := &Sessions{GNU: true, TTY: map[string]TTYInfo{}}
	for _, l := range []string{
		"ID=2\tUID=1000\tUSER=al\tTYPE=x11\tCLASS=user\tSEAT=seat0\tTTY=tty2\tDISPLAY=:0\tSERVICE=gdm\tLEADER=5\tREALTIME=1000000",
		"ID=c1\tUID=110\tUSER=gdm\tTYPE=wayland\tCLASS=greeter\tSEAT=seat0\tSERVICE=gdm\tLEADER=4\tREALTIME=1000000",
		"ID=7\tUID=1000\tUSER=al\tTYPE=web\tCLASS=user\tSERVICE=cockpit\tREMOTE_HOST=h\tREMOTE_USER=bo\tLEADER=6\tREALTIME=1000000",
		"ID=8\tUID=1000\tUSER=al\tTYPE=tty\tCLASS=user\tSERVICE=sshd\tLEADER=7\tREALTIME=1000000",
		"ID=9\tUID=1000\tUSER=al\tTYPE=unspecified\tCLASS=manager\tSERVICE=systemd-user\tLEADER=8\tREALTIME=1000000",
	} {
		s.Logind = append(s.Logind, parseLogindLine(l))
	}
	s.gnuRecords(0)
	var got []string
	for _, e := range s.Entries {
		got = append(got, strings.Join([]string{e.User, e.Line, e.Host, strconv.Itoa(e.PID)}, "|"))
	}
	want := "al|seat0|:0|5 al|tty2|:0|5 gdm|seat0||4 al|cockpit|bo@h|6 al|sshd||7"
	if strings.Join(got, " ") != want {
		t.Errorf("got  %s\nwant %s", strings.Join(got, " "), want)
	}
	if !s.NoPtys {
		t.Error("NoPtys not set for a recording without the ptys")
	}
}
