package query

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"clifr/internal/store"
	"clifr/internal/testrec"
)

// Lines from BCC's tools in the test VMs (2026-12-07,
// bench/results/bcc-captures-20261207): 0.36.1 (AlmaLinux 9), 0.25.0 (Rocky
// 8), 0.18.0 (Ubuntu 22.04).

var bccClock = func(int64) string { return "09:46:29" }

func TestExecsnoopLayout(t *testing.T) {
	seq := make([]string, 31)
	seq[0] = "/bin/echo"
	for i := 1; i <= 30; i++ {
		seq[i] = "a" + strconv.Itoa(i)
	}
	two := []string{"/bin/echo", "two words", `q"uote`, ""}
	from := int64(1_000_000)
	for _, c := range []struct {
		name, style string
		o           ExecsnoopOpts
		lines       []ExecLine
		want        string
	}{
		{"0.18 -T -U", "0.18", ExecsnoopOpts{Time: true, PrintUID: true, MaxArgs: 20},
			[]ExecLine{{PID: 13281, PPID: 13103, UID: 1000, Comm: "echo", Args: seq}},
			"TIME     UID   PCOMM            PID    PPID   RET ARGS\n" +
				"09:46:29 1000  echo             13281  13103    0 /bin/echo a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 a11 a12 a13 a14 a15 a16 a17 a18 a19 \n"},
		{"0.25 --max-args 5", "0.25", ExecsnoopOpts{MaxArgs: 5},
			[]ExecLine{{PID: 38088, PPID: 37878, Comm: "echo", Args: seq}},
			"PCOMM            PID     PPID    RET ARGS\n" +
				"echo             38088   37878     0 /bin/echo a1 a2 a3 a4 \n"},
		{"0.36 -t -q -U", "", ExecsnoopOpts{Timestamp: true, Quote: true, PrintUID: true, MaxArgs: 20},
			[]ExecLine{{TS: from + 29_675, PID: 21362, PPID: 21151, UID: 1000, Comm: "echo", Args: two}},
			"TIME(s) UID   COMM             PID     PPID    RET ARGS\n" +
				`29.675  1000  echo             21362   21151     0 "/bin/echo" "two words" "q\"uote" ""` + "\n"},
		{"0.36 -M", "", ExecsnoopOpts{PrintPComm: true, MaxArgs: 20},
			[]ExecLine{{PID: 21357, PPID: 21151, Comm: "env", PComm: "bash", Args: []string{"/usr/bin/env", "FOO=1", "/bin/echo", "chained"}}},
			"COMM             PID     PCOMM            PPID    RET ARGS\n" +
				"env              21357   bash             21151     0 /usr/bin/env FOO=1 /bin/echo chained\n"},
		// bench/results/bcc-captures-20261208: -x (0.18, 0.36), -C (0.36).
		{"0.18 -x", "0.18", ExecsnoopOpts{Fails: true, MaxArgs: 20},
			[]ExecLine{{PID: 1461, PPID: 1283, Comm: "sh", Ret: -2, Args: []string{"/usr/local/sbin/env", "FOO=1", "/bin/echo", "chained"}}},
			"PCOMM            PID    PPID   RET ARGS\n" +
				"sh               1461   1283    -2 /usr/local/sbin/env FOO=1 /bin/echo chained\n"},
		{"0.36 -x", "", ExecsnoopOpts{Fails: true, MaxArgs: 20},
			[]ExecLine{{PID: 1513, PPID: 1304, Comm: "env", Ret: -2, Args: []string{"/nonexistent/other"}}},
			"COMM             PID     PPID    RET ARGS\n" +
				"env              1513    1304     -2 /nonexistent/other\n"},
		{"-C in 0.25's release: 0.36's layout; CPU unknown", "0.25", ExecsnoopOpts{PrintCPU: true, MaxArgs: 20},
			[]ExecLine{{PID: 1511, PPID: 1304, Comm: "echo", CPU: ptrInt(2), Args: []string{"/bin/echo", "chained"}},
				{PID: 1512, PPID: 1304, Comm: "echo", Args: []string{"/bin/echo"}}},
			"COMM             PID     PPID    CPU  RET ARGS\n" +
				"echo             1511    1304    2      0 /bin/echo chained\n" +
				"echo             1512    1304    ?      0 /bin/echo\n"},
		{"failed exec cut at 20 arguments, --max-args 30", "", ExecsnoopOpts{Fails: true, MaxArgs: 30},
			[]ExecLine{{PID: 7, PPID: 1, Comm: "sh", Ret: -13, More: true, Args: seq[:20]}},
			"COMM             PID     PPID    RET ARGS\n" +
				"sh               7       1       -13 /bin/echo a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 a11 a12 a13 a14 a15 a16 a17 a18 a19 \n"},
		{"unknown parent, newline", "", ExecsnoopOpts{MaxArgs: 20},
			[]ExecLine{{PID: 5, Comm: "x", Args: []string{"/x", "a\nb"}}},
			"COMM             PID     PPID    RET ARGS\n" +
				"x                5       ?         0 /x a\\nb\n"},
	} {
		var b strings.Builder
		PrintExecsnoop(&b, c.lines, c.o, c.style, from, bccClock)
		if b.String() != c.want {
			t.Errorf("%s:\n%s\nwant:\n%s", c.name, b.String(), c.want)
		}
	}
}

// execArgv: the file name replaces argv[0]; exact arguments when recorded.
func TestExecArgv(t *testing.T) {
	for _, c := range []struct {
		exe, cmd string
		argv0    int
		args     string
		want     string
	}{
		{"/usr/bin/env", "env FOO=1 /bin/echo chained", 3, "", "/usr/bin/env|FOO=1|/bin/echo|chained"},
		{"/bin/sh", "sh -c exec a b", 2, "sh\x00-c\x00exec a b", "/bin/sh|-c|exec a b"},
		{"", "/bin/true", 9, "", "/bin/true"},
		{"/bin/echo", "echo a", 0, "", "/bin/echo|a"},
	} {
		got, _ := execArgv(c.exe, c.cmd, c.argv0, c.args)
		if strings.Join(got, "|") != c.want {
			t.Errorf("execArgv(%q, %q): %q, want %q", c.exe, c.cmd, strings.Join(got, "|"), c.want)
		}
	}
	// execsnoop's MAXARG loop: the "..." it cannot read is an empty argument
	// only when MAXARG-1 arguments exist.
	if got := strings.Join(execsnoopArgv([]string{"/x", "a", "b"}, false, 3), "|"); got != "/x|a|b|" {
		t.Errorf("max 3 of 2 arguments: %q", got)
	}
	if got := strings.Join(execsnoopArgv([]string{"/x", "a"}, false, 3), "|"); got != "/x|a" {
		t.Errorf("max 3 of 1 argument: %q", got)
	}
	long := strings.Repeat("y", 200)
	if got := execsnoopArgv([]string{"/x", long}, false, 20); len(got[1]) != 128 {
		t.Errorf("argument not cut to 128 bytes: %d", len(got[1]))
	}
}

func TestTcpconnectLayout(t *testing.T) {
	lines := []TCPLine{
		{TS: 0, PID: 38093, UID: 1000, Comm: "curl", IP: 4, LAddr: "127.0.0.1", LPort: 34088, RAddr: "127.0.0.1", RPort: 8765},
		{TS: 4, PID: 38094, UID: 1000, Comm: "curl", IP: 6, LAddr: "::1", LPort: 36816, RAddr: "::1", RPort: 8766},
		{TS: 19, PID: 38099, UID: 0, Comm: "curl", IP: 4, LAddr: "127.0.0.1", LPort: 34094, RAddr: "127.0.0.1", RPort: 8765},
	}
	var b strings.Builder
	PrintTcpconnect(&b, lines, TcpconnectOpts{Timestamp: true, PrintUID: true, LPort: true}, "0.25")
	want := "Tracing connect ... Hit Ctrl-C to end\n" +
		"TIME(s)  UID   PID     COMM         IP SADDR            LPORT  DADDR            DPORT \n" +
		"0.000    1000  38093   curl         4  127.0.0.1        34088  127.0.0.1        8765   \n" +
		"0.004    1000  38094   curl         6  ::1              36816  ::1              8766   \n" +
		"0.019    0     38099   curl         4  127.0.0.1        34094  127.0.0.1        8765   \n"
	if b.String() != want {
		t.Errorf("tcpconnect -t -U -L:\n%s\nwant:\n%s", b.String(), want)
	}
	b.Reset()
	PrintTcpconnect(&b, lines[:1], TcpconnectOpts{}, "0.18")
	want = "Tracing connect ... Hit Ctrl-C to end\n" +
		"PID    COMM         IP SADDR            DADDR            DPORT \n" +
		"38093  curl         4  127.0.0.1        127.0.0.1        8765   \n"
	if b.String() != want {
		t.Errorf("tcpconnect 0.18:\n%s\nwant:\n%s", b.String(), want)
	}
	b.Reset()
	PrintTcpconnect(&b, lines, TcpconnectOpts{Count: true}, "")
	want = "Tracing connect ... Hit Ctrl-C to end\n\n" +
		"LADDR                     RADDR                     RPORT                CONNECTS  \n" +
		"127.0.0.1                 127.0.0.1                 8765                 2         \n" +
		"::1                       ::1                       8766                 1         \n"
	if b.String() != want {
		t.Errorf("tcpconnect -c:\n%s\nwant:\n%s", b.String(), want)
	}
}

func TestTcpacceptLayout(t *testing.T) {
	lines := []TCPLine{
		{TS: 0, PID: 21352, Comm: "python3", IP: 4, LAddr: "127.0.0.1", LPort: 8765, RAddr: "127.0.0.1", RPort: 40194},
		{TS: 8, PID: 21353, Comm: "python3", IP: 6, LAddr: "::1", LPort: 8766, RAddr: "::1", RPort: 58786},
	}
	var b strings.Builder
	PrintTcpaccept(&b, lines, true, true, func(int64) string { return "09:46:40" })
	want := "TIME     TIME(s)  PID     COMM         IP RADDR            RPORT LADDR            LPORT\n" +
		"09:46:40 0.000    21352   python3      4  127.0.0.1        40194 127.0.0.1        8765 \n" +
		"09:46:40 0.008    21353   python3      6  ::1              58786 ::1              8766 \n"
	if b.String() != want {
		t.Errorf("tcpaccept -T -t:\n%s\nwant:\n%s", b.String(), want)
	}
}

// tcptracer's lines in AlmaLinux 9 (BCC 0.36.1, 2026-12-07).
func TestTcptracerLayout(t *testing.T) {
	const ns = 4026531840
	lines := []TracerLine{
		{TS: 0, Type: "C", PID: 1365, Comm: "curl", IP: 4, SAddr: "127.0.0.1", DAddr: "127.0.0.1", SPort: 52430, DPort: 8765, NetNS: ns},
		{TS: 1, Type: "A", PID: 1303, Comm: "python3", IP: 4, SAddr: "127.0.0.1", DAddr: "127.0.0.1", SPort: 8765, DPort: 52430, NetNS: ns},
		{TS: 11, Type: "X", PID: 1305, Comm: "python3", IP: 6, SAddr: "::ffff:127.0.0.1", DAddr: "::ffff:127.0.0.1", SPort: 8767, DPort: 45088, NetNS: ns, Mapped: true},
		{TS: 12, Type: "C", PID: 1377, Comm: "python3", IP: 6, SAddr: "::ffff:127.0.0.1", DAddr: "::ffff:127.0.0.1", SPort: 52448, DPort: 8765, NetNS: ns, Mapped: true},
	}
	for _, c := range []struct {
		name string
		o    TracerOpts
		want string
	}{
		{"default", TracerOpts{}, "T  PID    COMM             IP SADDR            DADDR            SPORT  DPORT \n" +
			"C  1365   curl             4  127.0.0.1        127.0.0.1        52430  8765  \n" +
			"A  1303   python3          4  127.0.0.1        127.0.0.1        8765   52430 \n" +
			"X  1305   python3          6  [::ffff:127.0.0.1] [::ffff:127.0.0.1] 8767   45088 \n"},
		{"-t", TracerOpts{Timestamp: true}, "TIME(s)  T  PID    COMM             IP SADDR            DADDR            SPORT  DPORT \n" +
			"0.000    C  1365   curl             4  127.0.0.1        127.0.0.1        52430  8765  \n" +
			"0.001    A  1303   python3          4  127.0.0.1        127.0.0.1        8765   52430 \n" +
			"0.011    X  1305   python3          6  [::ffff:127.0.0.1] [::ffff:127.0.0.1] 8767   45088 \n"},
		{"-v -t", TracerOpts{Verbose: true, Timestamp: true, IP: 4},
			"TIME(ns)      TYPE         PID    COMM             IP SADDR            DADDR            SPORT  DPORT  NETNS   \n" +
				"0             connect      1365   curl             4  127.0.0.1        127.0.0.1        52430  8765   4026531840\n" +
				"1000000       accept       1303   python3          4  127.0.0.1        127.0.0.1        8765   52430  4026531840\n"},
		{"-v -N", TracerOpts{Verbose: true, NetNS: ns, PID: 1305},
			"TYPE         PID    COMM             IP SADDR            DADDR            SPORT  DPORT  \n" +
				"close        1305   python3          6  [::ffff:127.0.0.1] [::ffff:127.0.0.1] 8767   45088 \n"},
		// With -6 the mapped connect has its C.
		{"-6", TracerOpts{IP: 6}, "T  PID    COMM             IP SADDR            DADDR            SPORT  DPORT \n" +
			"X  1305   python3          6  [::ffff:127.0.0.1] [::ffff:127.0.0.1] 8767   45088 \n" +
			"C  1377   python3          6  [::ffff:127.0.0.1] [::ffff:127.0.0.1] 52448  8765  \n"},
	} {
		var b strings.Builder
		PrintTcptracer(&b, FilterTracer(lines, c.o), c.o)
		want := "Tracing TCP established connections. Ctrl-C to end.\n" + c.want
		if b.String() != want {
			t.Errorf("tcptracer %s:\n%s\nwant:\n%s", c.name, b.String(), want)
		}
	}
}

// TestTracerEvents: tcptracer's rules on recorded connections.
func TestTracerEvents(t *testing.T) {
	ip := func(s string) store.Addr { return store.AddrOf(netip.MustParseAddr(s)) }
	conn := func(id int64, lport uint16, dir store.Direction, first uint8, open, closeTS, ownerUntil int64) store.TCPConn {
		return store.TCPConn{ID: id, PID: 10, StartTime: 900, FD: -1, Family: 4, LAddr: ip("10.0.0.1"), LPort: lport,
			RAddr: ip("10.0.0.2"), RPort: 443, Direction: dir, OpenTS: open, CloseTS: closeTS, LastSeen: closeTS,
			OwnerUntil: ownerUntil, FirstState: first, Source: store.SrcEBPF}
	}
	refused := conn(2, 4002, store.DirActive, 2, 2000, 2001, 2002)
	refused.ResetsReceived = 1
	nokernel := conn(6, 4006, store.DirActive, 2, 2600, 0, 0)
	nokernel.PID = 0
	mapped := conn(7, 4007, store.DirActive, 2, 2700, 2800, 2800)
	mapped.Family, mapped.LAddr, mapped.RAddr = 6, ip("::ffff:10.0.0.1"), ip("::ffff:10.0.0.2")
	listener := conn(8, 22, store.DirPassive, 10, 100, 0, 3000)
	listener.RAddr, listener.RPort = store.Addr{}, 0
	db := testrec.Open(t, nil, &store.Batch{Sample: store.Sample{TS: 1000},
		ProcInserts: []store.ProcRow{{ID: 101, PID: 10, StartTime: 900, PPID: 1, Comm: "app",
			Cmdline: "app", Argv0Len: 3, FirstSeen: 400, Source: "sample"}},
		TCPConns: []store.TCPConn{
			conn(1, 4001, store.DirActive, 2, 1500, 2600, 2500), // connect, established, closed: C, X
			refused, // refused: X only
			conn(3, 4003, store.DirActive, 2, 2100, 2200, 2200), // closed in SYN_SENT by the application: none
			conn(4, 443, store.DirPassive, 3, 2300, 2500, 2450), // accepted and closed: A, X
			conn(5, 4005, store.DirActive, 2, 500, 2350, 2300),  // established before the range: X only
			nokernel, // no process: counted
			mapped,   // mapped: X (C only with -6)
			listener, // listener closed: none
		},
		TCPTrans: []store.TCPTransition{
			{ConnID: 1, TS: 1501, Old: 2, New: 1},
			{ConnID: 2, TS: 2001, Old: 2, New: 7},
			{ConnID: 3, TS: 2200, Old: 2, New: 7},
			{ConnID: 4, TS: 2301, Old: 3, New: 1},
			{ConnID: 5, TS: 501, Old: 2, New: 1},
			{ConnID: 6, TS: 2601, Old: 2, New: 1},
			{ConnID: 7, TS: 2701, Old: 2, New: 1},
		},
	}, &store.Batch{Sample: store.Sample{TS: 5000}})
	lines, unknown, err := TracerEvents(db, 1000, 4000, 99)
	if err != nil {
		t.Fatal(err)
	}
	show := func(ls []TracerLine) string {
		var got []string
		for _, l := range ls {
			got = append(got, fmt.Sprintf("%d %s %d %d", l.TS, l.Type, l.SPort, l.NetNS))
		}
		return strings.Join(got, "\n")
	}
	want := "1501 C 4001 99\n2002 X 4002 99\n2300 A 443 99\n2300 X 4005 99\n2450 X 443 99\n2500 X 4001 99\n2701 C 4007 99\n2800 X 4007 99"
	if got := show(lines); got != want {
		t.Errorf("events:\n%s\nwant:\n%s", got, want)
	}
	if unknown != 1 {
		t.Errorf("%d without a process, want 1", unknown)
	}
	if got, want := show(FilterTracer(lines, TracerOpts{})), strings.Replace(want, "2701 C 4007 99\n", "", 1); got != want {
		t.Errorf("default filter (no mapped C):\n%s\nwant:\n%s", got, want)
	}
	if got := show(FilterTracer(lines, TracerOpts{IP: 6})); got != "2701 C 4007 99\n2800 X 4007 99" {
		t.Errorf("-6:\n%s", got)
	}
}

// Execs: failed execs only with fails, their "..." marker taken off, the CPU
// of replaced and last execs (nil where not recorded).
func TestExecsFailsCPU(t *testing.T) {
	ts := int64(2000)
	args21 := make([]string, 21)
	for i := range 20 {
		args21[i] = "a" + strconv.Itoa(i)
	}
	args21[20] = "..."
	db := testrec.Open(t, nil, &store.Batch{Sample: store.Sample{TS: 3000},
		ProcInserts: []store.ProcRow{{ID: 101, PID: 10, StartTime: 900, PPID: 1, Comm: "echo", Cmdline: "echo hi", Argv0Len: 4,
			FirstSeen: 1000, Source: "ebpf", Exe: "/bin/echo", ExecTS: &ts, ExecCPU: 4}},
		Execs: []store.ExecRow{
			{TS: 1500, PID: 10, StartTime: 900, PPID: 1, Comm: "sh", Exe: "/bin/sh", Cmdline: "sh -c x", Argv0Len: 2, CPU: 1},
			{TS: 1700, PID: 10, StartTime: 900, PPID: 1, Comm: "sh", Exe: "/nope/echo", Cmdline: "echo hi", Argv0Len: 4, CPU: 3, Ret: -2},
			{TS: 1800, PID: 10, StartTime: 900, PPID: 1, Comm: "sh", Exe: "/nope/long", Cmdline: strings.Join(args21, " "), Argv0Len: 2, Ret: -13},
		}})
	cpu := func(l ExecLine) string {
		if l.CPU == nil {
			return "?"
		}
		return strconv.Itoa(*l.CPU)
	}
	for _, fails := range []bool{false, true} {
		lines, err := Execs(db, 0, 5000, false, fails)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, l := range lines {
			got = append(got, fmt.Sprintf("%d %d cpu %s more %v %s", l.TS, l.Ret, cpu(l), l.More, strings.Join(l.Args, "|")))
		}
		want := []string{"1500 0 cpu 0 more false /bin/sh|-c|x"}
		if fails {
			want = append(want, "1700 -2 cpu 2 more false /nope/echo|hi",
				"1800 -13 cpu ? more true /nope/long|a1|a2|a3|a4|a5|a6|a7|a8|a9|a10|a11|a12|a13|a14|a15|a16|a17|a18|a19")
		}
		want = append(want, "2000 0 cpu 3 more false /bin/echo|hi")
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("fails %v:\n%s\nwant:\n%s", fails, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

// tcpretrans: lines from bench/results/bcc-captures-20261208 (Alma 9's 0.36.1,
// Rocky 8's 0.25.0: the same); 0.18 from its code (Ubuntu 22.04's does not
// compile).
func TestTcpretransLayout(t *testing.T) {
	lines := []RetransLine{
		{PID: 0, IP: 4, LAddr: "127.0.0.1", LPort: 42402, RAddr: "127.0.0.1", RPort: 8770, State: "ESTABLISHED", TLP: true},
		{PID: 0, IP: 4, LAddr: "127.0.0.1", LPort: 42402, RAddr: "127.0.0.1", RPort: 8770, State: "ESTABLISHED", Seq: 3436900944},
		{PID: 2400, IP: 6, LAddr: "::ffff:127.0.0.1", LPort: 39626, RAddr: "::ffff:127.0.0.1", RPort: 8772, State: "FIN_WAIT1", Seq: 2923960369},
	}
	clock := func(int64) string { return "00:42:40" }
	for _, c := range []struct {
		name, style string
		o           RetransOpts
		want        string
	}{
		{"-l -s", "", RetransOpts{Sequence: true},
			"Tracing retransmits ... Hit Ctrl-C to end\n" +
				"TIME     PID     IP LADDR:LPORT          T> RADDR:RPORT          STATE        SEQ       \n" +
				"00:42:40 0       4  127.0.0.1:42402      L> 127.0.0.1:8770       ESTABLISHED  0\n" +
				"00:42:40 0       4  127.0.0.1:42402      R> 127.0.0.1:8770       ESTABLISHED  3436900944\n" +
				"00:42:40 2400    6  ::ffff:127.0.0.1:39626 R> ::ffff:127.0.0.1:8772 FIN_WAIT1    2923960369\n"},
		{"0.18", "0.18", RetransOpts{},
			"Tracing retransmits ... Hit Ctrl-C to end\n" +
				"TIME     PID    IP LADDR:LPORT          T> RADDR:RPORT          STATE\n" +
				"00:42:40 0      4  127.0.0.1:42402      L> 127.0.0.1:8770       ESTABLISHED\n" +
				"00:42:40 0      4  127.0.0.1:42402      R> 127.0.0.1:8770       ESTABLISHED\n" +
				"00:42:40 2400   6  ::ffff:127.0.0.1:39626 R> ::ffff:127.0.0.1:8772 FIN_WAIT1\n"},
		{"-c -l", "", RetransOpts{Count: true},
			"Tracing retransmits ... Hit Ctrl-C to end\n\n" +
				"LADDR:LPORT               RADDR:RPORT               RETRANSMITS\n" +
				"[127.0.0.1]#42402    <-> [127.0.0.1]#8770              2\n" +
				"[::ffff:127.0.0.1]#39626 <-> [::ffff:127.0.0.1]#8772          1\n"},
	} {
		var b strings.Builder
		PrintTcpretrans(&b, lines, c.o, c.style, clock)
		if b.String() != c.want {
			t.Errorf("%s:\n%s\nwant:\n%s", c.name, b.String(), c.want)
		}
	}
	// -c: each family by count ascending, ties in the order of their first one.
	var b strings.Builder
	l := func(port int) RetransLine {
		return RetransLine{IP: 4, LAddr: "10.0.0.1", LPort: port, RAddr: "10.0.0.2", RPort: 443}
	}
	PrintTcpretrans(&b, []RetransLine{l(1), l(2), l(1), l(3)}, RetransOpts{Count: true}, "", clock)
	if want := "[10.0.0.1]#2         <-> [10.0.0.2]#443                1\n[10.0.0.1]#3         <-> [10.0.0.2]#443                1\n[10.0.0.1]#1         <-> [10.0.0.2]#443                2\n"; !strings.HasSuffix(b.String(), want) {
		t.Errorf("-c order:\n%s", b.String())
	}
}

// Retransmits: tail loss probes only with tlp; states by name.
func TestRetransmits(t *testing.T) {
	ip := func(s string) store.Addr { return store.AddrOf(netip.MustParseAddr(s)) }
	r := func(ts int64, tlp bool, state uint8) store.TCPRetrans {
		return store.TCPRetrans{TS: ts, PID: 7, Seq: 4000000000, Family: 4, LAddr: ip("10.0.0.1"), LPort: 5000,
			RAddr: ip("10.0.0.2"), RPort: 443, State: state, TLP: tlp}
	}
	db := testrec.Open(t, nil, &store.Batch{Sample: store.Sample{TS: 3000},
		TCPRetrans: []store.TCPRetrans{r(1000, true, 1), r(1100, false, 1), r(1200, false, 4), r(5000, false, 1)}})
	for _, tlp := range []bool{false, true} {
		lines, err := Retransmits(db, 0, 4000, tlp)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, l := range lines {
			got = append(got, fmt.Sprintf("%d %v %s %d %s:%d", l.TS, l.TLP, l.State, l.Seq, l.LAddr, l.LPort))
		}
		want := "1100 false ESTABLISHED 4000000000 10.0.0.1:5000|1200 false FIN_WAIT1 4000000000 10.0.0.1:5000"
		if tlp {
			want = "1000 true ESTABLISHED 4000000000 10.0.0.1:5000|" + want
		}
		if strings.Join(got, "|") != want {
			t.Errorf("tlp %v: %s", tlp, strings.Join(got, "|"))
		}
	}
}
