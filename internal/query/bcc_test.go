package query

import (
	"strconv"
	"strings"
	"testing"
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
	if got := strings.Join(execsnoopArgv([]string{"/x", "a", "b"}, 3), "|"); got != "/x|a|b|" {
		t.Errorf("max 3 of 2 arguments: %q", got)
	}
	if got := strings.Join(execsnoopArgv([]string{"/x", "a"}, 3), "|"); got != "/x|a" {
		t.Errorf("max 3 of 1 argument: %q", got)
	}
	long := strings.Repeat("y", 200)
	if got := execsnoopArgv([]string{"/x", long}, 20); len(got[1]) != 128 {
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
