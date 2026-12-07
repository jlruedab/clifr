// execsnoop, tcpconnect and tcpaccept as BCC's tools print them. The output
// follows BCC's Python code (execsnoop.py, tcpconnect.py, tcpaccept.py,
// Copyright 2015 Brendan Gregg, 2016 Netflix, Inc., Apache-2.0; releases
// 0.18, 0.25, 0.29, 0.35 and 0.36: packaging/notices/bcc.txt).

package query

import (
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"clifr/internal/store"
)

// bccArgSize: execsnoop reads each argument into a 128-byte buffer (ARGSIZE).
const bccArgSize = 128

// ExecLine is one exec, from the execs table (an exec a later one
// replaced, schema 17) or a process's last exec (processes.exec_ts).
type ExecLine struct {
	TS    int64    `json:"ts_ms"`
	PID   int      `json:"pid"`
	PPID  int      `json:"ppid"`
	UID   int      `json:"uid"`
	Comm  string   `json:"comm"`
	PComm string   `json:"pcomm,omitempty"`
	Args  []string `json:"args"` // the file name given to execve, then argv[1:]
	// Exact: the arguments' boundaries are recorded; otherwise the command
	// line was split at spaces.
	Exact bool `json:"exact"`
}

// Execs returns the execs in [from, to] in time order (with the parent's
// comm at the exec when pcomm).
func Execs(db *store.DB, from, to int64, pcomm bool) ([]ExecLine, error) {
	parent := `''`
	if pcomm {
		parent = `COALESCE((SELECT q.comm FROM processes q WHERE q.pid = e.ppid AND q.start_time <= e.ts
			AND (COALESCE(q.exit_ts, q.ended, q.last_seen) IS NULL OR COALESCE(q.exit_ts, q.ended, q.last_seen) >= e.ts)
			ORDER BY q.start_time DESC LIMIT 1), '')`
	}
	q, err := db.Query(`
		WITH e AS (
			SELECT ts, pid, ppid, uid, comm, exe, cmdline, argv0_len, args, 0 AS last FROM execs WHERE ts >= ?1 AND ts <= ?2
			UNION ALL
			SELECT p.exec_ts, p.pid, p.ppid, COALESCE(p.ruid, p.uid), p.comm, COALESCE(p.exe, ''), p.cmdline,
			       COALESCE(p.argv0_len, 0), '', 1
			FROM `+procByKey+` p WHERE p.exec_ts >= ?1 AND p.exec_ts <= ?2)
		SELECT ts, pid, ppid, uid, comm, exe, cmdline, argv0_len, args, `+parent+`
		FROM e ORDER BY ts, last, pid`, from, to)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	var out []ExecLine
	for q.Next() {
		var l ExecLine
		var exe, cmd, args string
		var argv0 int
		if err := q.Scan(&l.TS, &l.PID, &l.PPID, &l.UID, &l.Comm, &exe, &cmd, &argv0, &args, &l.PComm); err != nil {
			return nil, err
		}
		l.Args, l.Exact = execArgv(exe, cmd, argv0, args)
		out = append(out, l)
	}
	return out, q.Err()
}

// execArgv is what execsnoop collects: the file name given to execve (argv[0]
// when it was not recorded), then argv[1:]: from args (NUL-separated) when
// recorded, else the command line split at spaces.
func execArgv(exe, cmd string, argv0 int, args string) ([]string, bool) {
	var argv []string
	exact := args != ""
	if exact {
		argv = strings.Split(args, "\x00")
	} else {
		first, rest := cmd, ""
		if argv0 > 0 && argv0 <= len(cmd) {
			first, rest = cmd[:argv0], strings.TrimPrefix(cmd[argv0:], " ")
		} else {
			first, rest, _ = strings.Cut(cmd, " ")
		}
		argv = []string{first}
		if rest != "" {
			argv = append(argv, strings.Split(rest, " ")...)
		}
	}
	if exe != "" {
		argv[0] = exe
	}
	return argv, exact
}

// ExecsnoopOpts are execsnoop's options.
type ExecsnoopOpts struct {
	Time, Timestamp, PrintUID, Quote, PrintPComm bool
	UID                                          int // -u; 0: every user (execsnoop's "if args.uid:")
	PPID                                         int // -P; 0: every parent
	Name, Line                                   *regexp.Regexp
	MaxArgs                                      int // --max-args (20)
}

// ExecsnoopFilter applies execsnoop's filters, in its order (the UID and
// parent in the kernel, the name and the line in Python).
func ExecsnoopFilter(lines []ExecLine, o ExecsnoopOpts) []ExecLine {
	var out []ExecLine
	for _, l := range lines {
		if o.UID != 0 && l.UID != o.UID || o.PPID != 0 && l.PPID != o.PPID {
			continue
		}
		if o.Name != nil && !o.Name.MatchString(l.Comm) {
			continue
		}
		if o.Line != nil && !o.Line.MatchString(strings.Join(execsnoopArgv(l.Args, o.MaxArgs), " ")) {
			continue
		}
		out = append(out, l)
	}
	return out
}

// execsnoopArgv is what execsnoop's kernel side submits: the file name and
// argv[1] .. argv[MAXARG-1], each cut to ARGSIZE bytes; when all of those
// exist, its "..." too, read with bpf_probe_read_user from the BPF stack,
// which fails: an empty argument.
func execsnoopArgv(argv []string, maxArgs int) []string {
	out := make([]string, 0, min(len(argv), maxArgs)+1)
	cut := func(s string) string {
		if len(s) > bccArgSize {
			return s[:bccArgSize]
		}
		return s
	}
	out = append(out, cut(argv[0]))
	for i := 1; i < maxArgs; i++ {
		if i >= len(argv) {
			return out
		}
		out = append(out, cut(argv[i]))
	}
	return append(out, "")
}

// PrintExecsnoop prints lines as execsnoop does, by the BCC release (style:
// "" 0.35/0.36, "0.29", "0.25", "0.18"; -M takes 0.36's layout). from is
// where -t counts from (execsnoop's start).
func PrintExecsnoop(w io.Writer, lines []ExecLine, o ExecsnoopOpts, style string, from int64, clock func(int64) string) {
	old := style != "" && !o.PrintPComm
	pidW := 7
	if style == "0.18" && old {
		pidW = 6
	}
	var b strings.Builder
	if o.Time {
		fmt.Fprintf(&b, "%-9s", "TIME")
	}
	if o.Timestamp {
		fmt.Fprintf(&b, "%-8s", "TIME(s)")
	}
	if o.PrintUID {
		fmt.Fprintf(&b, "%-6s", "UID")
	}
	if old {
		fmt.Fprintf(&b, "%-16s %-*s %-*s %3s %s", "PCOMM", pidW, "PID", pidW, "PPID", "RET", "ARGS")
	} else {
		fmt.Fprintf(&b, "%-16s %-7s ", "COMM", "PID")
		if o.PrintPComm {
			fmt.Fprintf(&b, "%-16s ", "PCOMM")
		}
		fmt.Fprintf(&b, "%-7s %3s %s", "PPID", "RET", "ARGS")
	}
	fmt.Fprintln(w, b.String())
	for _, l := range lines {
		b.Reset()
		argv := execsnoopArgv(l.Args, o.MaxArgs)
		if o.Quote {
			for i, a := range argv {
				argv[i] = `"` + strings.ReplaceAll(a, `"`, `\"`) + `"`
			}
		}
		if o.Time {
			fmt.Fprintf(&b, "%-9s", clock(l.TS))
		}
		if o.Timestamp {
			fmt.Fprintf(&b, "%-8.3f", float64(l.TS-from)/1000)
		}
		if o.PrintUID {
			fmt.Fprintf(&b, "%-6d", l.UID)
		}
		ppid := "?"
		if l.PPID > 0 {
			ppid = fmt.Sprint(l.PPID)
		}
		text := strings.ReplaceAll(strings.Join(argv, " "), "\n", `\n`)
		if old {
			fmt.Fprintf(&b, "%-16s %-*d %-*s %3d %s", l.Comm, pidW, l.PID, pidW, ppid, 0, text)
		} else {
			fmt.Fprintf(&b, "%-16s %-7d ", l.Comm, l.PID)
			if o.PrintPComm {
				fmt.Fprintf(&b, "%-16s ", l.PComm)
			}
			fmt.Fprintf(&b, "%-7s %3d %s", ppid, 0, text)
		}
		fmt.Fprintln(w, b.String())
	}
}

// TCPLine is one connect (tcpconnect) or accept (tcpaccept).
type TCPLine struct {
	TS    int64  `json:"ts_ms"`
	PID   int    `json:"pid"`
	UID   int    `json:"uid"`
	Comm  string `json:"comm"`
	IP    int    `json:"ip"`
	LAddr string `json:"laddr"`
	LPort int    `json:"lport"`
	RAddr string `json:"raddr"`
	RPort int    `json:"rport"`
}

// TCPEvents returns the connections opened in [from, to] in time order:
// active ones seen from their SYN (connect), or passive ones (accepted:
// with the process that accepted them), and how many had no known process
// (left out). connect: an IPv4-mapped IPv6 connection is listed as IPv4, as
// the kernel's tcp_v6_connect hands it to tcp_v4_connect (tcpconnect's
// IPv4 probe reports it); tcpaccept reports the socket's own family.
func TCPEvents(db *store.DB, from, to int64, connect bool) ([]TCPLine, int, error) {
	cond := `c.direction = 'active' AND c.first_state = 2`
	if !connect {
		cond = `c.direction = 'passive' AND c.first_state = 3`
	}
	q, err := db.Query(`
		SELECT c.open_ts, c.pid, COALESCE(p.ruid, p.uid, -1), COALESCE(p.comm, ''), c.laddr, c.lport, c.raddr, c.rport
		FROM tcp_conns c
		LEFT JOIN `+procByKey+` p ON p.pid = c.pid AND p.start_time = c.start_time
		WHERE `+cond+` AND c.open_ts >= ?1 AND c.open_ts <= ?2
		ORDER BY c.open_ts, c.id`, from, to)
	if err != nil {
		return nil, 0, err
	}
	defer q.Close()
	var out []TCPLine
	unknown := 0
	for q.Next() {
		var l TCPLine
		var la, ra string
		if err := q.Scan(&l.TS, &l.PID, &l.UID, &l.Comm, &la, &l.LPort, &ra, &l.RPort); err != nil {
			return nil, 0, err
		}
		if l.PID == 0 {
			unknown++
			continue
		}
		lip, _ := netip.ParseAddr(la)
		rip, _ := netip.ParseAddr(ra)
		if connect && rip.Is4In6() {
			lip, rip = lip.Unmap(), rip.Unmap()
		}
		l.IP = 6
		if rip.Is4() {
			l.IP = 4
		}
		l.LAddr, l.RAddr = lip.String(), rip.String()
		out = append(out, l)
	}
	return out, unknown, q.Err()
}

// TCPFilter are tcpconnect's and tcpaccept's filters.
type TCPFilter struct {
	PID   int   // -p
	UID   int   // tcpconnect -u (-1: none)
	Ports []int // -P: tcpconnect the remote port, tcpaccept the local one
	IP    int   // -4, -6
}

// FilterTCP applies f; local: -P is the local port (tcpaccept).
func FilterTCP(lines []TCPLine, f TCPFilter, local bool) []TCPLine {
	var out []TCPLine
	for _, l := range lines {
		port := l.RPort
		if local {
			port = l.LPort
		}
		if f.PID != 0 && l.PID != f.PID || f.UID >= 0 && l.UID != f.UID || f.IP != 0 && l.IP != f.IP ||
			len(f.Ports) > 0 && !slices.Contains(f.Ports, port) {
			continue
		}
		out = append(out, l)
	}
	return out
}

// TcpconnectOpts are tcpconnect's output options.
type TcpconnectOpts struct {
	Timestamp, PrintUID, LPort, Count bool
}

// PrintTcpconnect prints lines as tcpconnect does (style "0.18": PID 6
// wide; -L takes the newer layout).
func PrintTcpconnect(w io.Writer, lines []TCPLine, o TcpconnectOpts, style string) {
	fmt.Fprintln(w, "Tracing connect ... Hit Ctrl-C to end")
	if o.Count {
		fmt.Fprintf(w, "\n%-25s %-25s %-20s %-10s\n", "LADDR", "RADDR", "RPORT", "CONNECTS")
		type key struct {
			ip           int
			saddr, daddr string
			dport        int
		}
		counts := map[key]int{}
		var order []key
		for _, l := range lines {
			k := key{l.IP, l.LAddr, l.RAddr, l.RPort}
			if counts[k] == 0 {
				order = append(order, k)
			}
			counts[k]++
		}
		for _, ip := range []int{4, 6} { // the IPv4 table, then the IPv6 one
			var ks []key
			for _, k := range order {
				if k.ip == ip {
					ks = append(ks, k)
				}
			}
			slices.SortStableFunc(ks, func(a, b key) int { return counts[b] - counts[a] })
			for _, k := range ks {
				fmt.Fprintf(w, "%-25s %-25s %-20d %-10d\n", k.saddr, k.daddr, k.dport, counts[k])
			}
		}
		return
	}
	pidW := 7
	if style == "0.18" && !o.LPort {
		pidW = 6
	}
	var b strings.Builder
	if o.Timestamp {
		fmt.Fprintf(&b, "%-9s", "TIME(s)")
	}
	if o.PrintUID {
		fmt.Fprintf(&b, "%-6s", "UID")
	}
	if o.LPort {
		fmt.Fprintf(&b, "%-7s %-12s %-2s %-16s %-6s %-16s %-6s", "PID", "COMM", "IP", "SADDR", "LPORT", "DADDR", "DPORT")
	} else {
		fmt.Fprintf(&b, "%-*s %-12s %-2s %-16s %-16s %-6s", pidW, "PID", "COMM", "IP", "SADDR", "DADDR", "DPORT")
	}
	fmt.Fprintln(w, b.String())
	for _, l := range lines {
		b.Reset()
		if o.Timestamp {
			fmt.Fprintf(&b, "%-9.3f", float64(l.TS-lines[0].TS)/1000) // from the first event printed
		}
		if o.PrintUID {
			fmt.Fprintf(&b, "%-6d", l.UID)
		}
		if o.LPort {
			fmt.Fprintf(&b, "%-7d %-12.12s %-2d %-16s %-6d %-16s %-6d ", l.PID, l.Comm, l.IP, l.LAddr, l.LPort, l.RAddr, l.RPort)
		} else {
			fmt.Fprintf(&b, "%-*d %-12.12s %-2d %-16s %-16s %-6d ", pidW, l.PID, l.Comm, l.IP, l.LAddr, l.RAddr, l.RPort)
		}
		fmt.Fprintln(w, b.String())
	}
}

// PrintTcpaccept prints lines as tcpaccept does (the same in every release).
func PrintTcpaccept(w io.Writer, lines []TCPLine, timeCol, timestamp bool, clock func(int64) string) {
	var b strings.Builder
	if timeCol {
		fmt.Fprintf(&b, "%-9s", "TIME")
	}
	if timestamp {
		fmt.Fprintf(&b, "%-9s", "TIME(s)")
	}
	fmt.Fprintf(&b, "%-7s %-12s %-2s %-16s %-5s %-16s %-5s", "PID", "COMM", "IP", "RADDR", "RPORT", "LADDR", "LPORT")
	fmt.Fprintln(w, b.String())
	for _, l := range lines {
		b.Reset()
		if timeCol {
			fmt.Fprintf(&b, "%-9s", clock(l.TS))
		}
		if timestamp {
			fmt.Fprintf(&b, "%-9.3f", float64(l.TS-lines[0].TS)/1000)
		}
		fmt.Fprintf(&b, "%-7d %-12.12s %-2d %-16s %-5d %-16s %-5d", l.PID, l.Comm, l.IP, l.RAddr, l.RPort, l.LAddr, l.LPort)
		fmt.Fprintln(w, b.String())
	}
}

// BccClock formats a time as execsnoop -T and tcpaccept -T do (local
// HH:MM:SS).
func BccClock(ts int64) string { return time.UnixMilli(ts).Format("15:04:05") }
