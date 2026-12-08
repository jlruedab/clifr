// execsnoop, tcpconnect, tcpaccept and tcptracer as BCC's tools print them.
// The output follows BCC's Python code (execsnoop.py, tcpconnect.py,
// tcpaccept.py, tcptracer.py, Copyright 2015 Brendan Gregg, 2016 Netflix,
// Inc., 2017-2020 Kinvolk GmbH, Apache-2.0; releases 0.18, 0.25, 0.29, 0.35
// and 0.36: packaging/notices/bcc.txt).

package query

import (
	"cmp"
	"database/sql"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"clifr/internal/store"
)

// bccArgSize: execsnoop reads each argument into a 128-byte buffer (ARGSIZE).
const bccArgSize = 128

// bccMaxArgs: execsnoop's default --max-args, the arguments clifrd reads of
// a failed exec.
const bccMaxArgs = 20

func ptrInt(v int) *int { return &v }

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
	Ret   int  `json:"ret"`           // 0, or a failed exec's -errno (schema 18)
	CPU   *int `json:"cpu,omitempty"` // the CPU at the exec's return; nil: not recorded (before schema 18)
	// More: a failed exec had more arguments than clifrd read (20: execsnoop's
	// default --max-args).
	More bool `json:"more,omitempty"`
}

// Execs returns the execs in [from, to] in time order (with the parent's
// comm at the exec when pcomm), the failed ones too when fails.
func Execs(db *store.DB, from, to int64, pcomm, fails bool) ([]ExecLine, error) {
	parent := `''`
	if pcomm {
		parent = `COALESCE((SELECT q.comm FROM processes q WHERE q.pid = e.ppid AND q.start_time <= e.ts
			AND (COALESCE(q.exit_ts, q.ended, q.last_seen) IS NULL OR COALESCE(q.exit_ts, q.ended, q.last_seen) >= e.ts)
			ORDER BY q.start_time DESC LIMIT 1), '')`
	}
	q, err := db.Query(`
		WITH e AS (
			SELECT ts, pid, ppid, uid, comm, exe, cmdline, argv0_len, args, cpu, COALESCE(ret, 0) AS ret, 0 AS last
			FROM execs WHERE ts >= ?1 AND ts <= ?2 AND (?3 OR COALESCE(ret, 0) = 0)
			UNION ALL
			SELECT p.exec_ts, p.pid, p.ppid, COALESCE(p.ruid, p.uid), p.comm, COALESCE(p.exe, ''), p.cmdline,
			       COALESCE(p.argv0_len, 0), '', p.exec_cpu, 0, 1
			FROM `+procByKey+` p WHERE p.exec_ts >= ?1 AND p.exec_ts <= ?2)
		SELECT ts, pid, ppid, uid, comm, exe, cmdline, argv0_len, args, cpu, ret, `+parent+`
		FROM e ORDER BY ts, last, pid`, from, to, fails)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	var out []ExecLine
	for q.Next() {
		var l ExecLine
		var exe, cmd, args string
		var argv0 int
		var cpu sql.NullInt64
		if err := q.Scan(&l.TS, &l.PID, &l.PPID, &l.UID, &l.Comm, &exe, &cmd, &argv0, &args, &cpu, &l.Ret, &l.PComm); err != nil {
			return nil, err
		}
		if cpu.Valid {
			l.CPU = ptrInt(int(cpu.Int64))
		}
		l.Args, l.Exact = execArgv(exe, cmd, argv0, args)
		// A failed exec's arguments are read as execsnoop reads them, with
		// its "..." when there were more than 20 (clifrd adds it).
		if l.Ret != 0 && len(l.Args) == bccMaxArgs+1 && l.Args[bccMaxArgs] == "..." {
			l.Args, l.More = l.Args[:bccMaxArgs], true
		}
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
	Fails, PrintCPU                              bool // -x, -C
	UID                                          int  // -u; 0: every user (execsnoop's "if args.uid:")
	PPID                                         int  // -P; 0: every parent
	Name, Line                                   *regexp.Regexp
	MaxArgs                                      int // --max-args (20)
}

// ExecsnoopFilter applies execsnoop's filters, in its order (the UID and
// parent in the kernel, the name and the line in Python).
func ExecsnoopFilter(lines []ExecLine, o ExecsnoopOpts) []ExecLine {
	var out []ExecLine
	for _, l := range lines {
		if o.UID != 0 && l.UID != o.UID || o.PPID != 0 && l.PPID != o.PPID || l.Ret != 0 && !o.Fails {
			continue
		}
		if o.Name != nil && !o.Name.MatchString(l.Comm) {
			continue
		}
		if o.Line != nil && !o.Line.MatchString(strings.Join(execsnoopArgv(l.Args, l.More, o.MaxArgs), " ")) {
			continue
		}
		out = append(out, l)
	}
	return out
}

// execsnoopArgv is what execsnoop's kernel side submits: the file name and
// argv[1] .. argv[MAXARG-1], each cut to ARGSIZE bytes; when all of those
// exist, its "..." too, read with bpf_probe_read_user from the BPF stack,
// which fails: an empty argument. more: argv was cut at bccMaxArgs (a failed
// exec): the arguments after it are unknown, the "..." is printed after them.
func execsnoopArgv(argv []string, more bool, maxArgs int) []string {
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
			if more {
				return append(out, "")
			}
			return out
		}
		out = append(out, cut(argv[i]))
	}
	return append(out, "")
}

// PrintExecsnoop prints lines as execsnoop does, by the BCC release (style:
// "" 0.35/0.36, "0.29", "0.25", "0.18"; -M and -C, new in 0.35, take its
// layout). from is where -t counts from (execsnoop's start).
func PrintExecsnoop(w io.Writer, lines []ExecLine, o ExecsnoopOpts, style string, from int64, clock func(int64) string) {
	old := style != "" && !o.PrintPComm && !o.PrintCPU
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
		fmt.Fprintf(&b, "%-7s ", "PPID")
		if o.PrintCPU {
			fmt.Fprintf(&b, "%-4s ", "CPU")
		}
		fmt.Fprintf(&b, "%3s %s", "RET", "ARGS")
	}
	fmt.Fprintln(w, b.String())
	for _, l := range lines {
		b.Reset()
		argv := execsnoopArgv(l.Args, l.More, o.MaxArgs)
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
			fmt.Fprintf(&b, "%-16s %-*d %-*s %3d %s", l.Comm, pidW, l.PID, pidW, ppid, l.Ret, text)
		} else {
			fmt.Fprintf(&b, "%-16s %-7d ", l.Comm, l.PID)
			if o.PrintPComm {
				fmt.Fprintf(&b, "%-16s ", l.PComm)
			}
			fmt.Fprintf(&b, "%-7s ", ppid)
			if o.PrintCPU {
				cpu := "?" // not recorded
				if l.CPU != nil {
					cpu = strconv.Itoa(*l.CPU)
				}
				fmt.Fprintf(&b, "%-4s ", cpu)
			}
			fmt.Fprintf(&b, "%3d %s", l.Ret, text)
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

// TracerLine is one of tcptracer's events: C a connect that reached
// ESTABLISHED, A an accept, X the application's close.
type TracerLine struct {
	TS     int64  `json:"ts_ms"`
	Type   string `json:"type"` // C, A, X
	PID    int    `json:"pid"`
	Comm   string `json:"comm"`
	IP     int    `json:"ip"` // the socket's family: 6 for an IPv4-mapped one
	SAddr  string `json:"saddr"`
	DAddr  string `json:"daddr"`
	SPort  int    `json:"sport"`
	DPort  int    `json:"dport"`
	NetNS  uint64 `json:"netns"`
	Mapped bool   `json:"mapped,omitempty"` // IPv4-mapped IPv6 addresses
	conn   int64
}

// TracerEvents returns tcptracer's events in [from, to] in time order, and
// how many more had no known process (left out). tcptracer (kprobes on
// tcp_v4_connect/tcp_v6_connect, tcp_set_state, tcp_close, inet_csk_accept):
//   - C when a connection it saw connect becomes ESTABLISHED: an active
//     connection's first ESTABLISHED transition;
//   - A when accept() returns: a passive connection with an owner, at its
//     open time (the accept time is not recorded);
//   - X at tcp_close (owner_until, the application's close) unless the
//     socket is still in SYN_SENT or SYN_RECV then, and only with both
//     addresses and ports set (no listeners). A connect refused or timed out
//     is in TCP_CLOSE by then: its X is printed, its C never was.
//
// netnsHost is the host's namespace inode (recorded as 0).
func TracerEvents(db *store.DB, from, to int64, netnsHost uint64) ([]TracerLine, int, error) {
	q, err := db.Query(`
		SELECT c.id, c.pid, COALESCE(p.comm, ''), c.laddr, c.lport, c.raddr, c.rport, c.direction, c.first_state,
		       c.open_ts, COALESCE(c.close_ts, 0), COALESCE(c.owner_until, 0), c.resets_received,
		       COALESCE(c.netns, 0), COALESCE(e.est, 0)
		FROM tcp_conns c
		LEFT JOIN `+procByKey+` p ON p.pid = c.pid AND p.start_time = c.start_time
		LEFT JOIN (SELECT conn_id, min(ts) AS est FROM tcp_transitions WHERE new_state = 1 GROUP BY conn_id) e ON e.conn_id = c.id
		WHERE c.open_ts <= ?2 AND (c.open_ts >= ?1 OR c.owner_until >= ?1 OR e.est >= ?1)`, from, to)
	if err != nil {
		return nil, 0, err
	}
	defer q.Close()
	var out []TracerLine
	unknown := 0
	in := func(ts int64) bool { return ts >= from && ts <= to }
	for q.Next() {
		var id, openTS, closeTS, ownerUntil, est int64
		var pid, lport, rport, first, resets int
		var netns uint64
		var comm, la, ra, dir string
		if err := q.Scan(&id, &pid, &comm, &la, &lport, &ra, &rport, &dir, &first, &openTS, &closeTS, &ownerUntil,
			&resets, &netns, &est); err != nil {
			return nil, 0, err
		}
		lip, _ := netip.ParseAddr(la)
		rip, _ := netip.ParseAddr(ra)
		if netns == 0 {
			netns = netnsHost
		}
		l := TracerLine{PID: pid, Comm: comm, IP: 4, SPort: lport, DPort: rport, NetNS: netns, conn: id}
		if lip.Is6() || rip.Is6() {
			l.IP, l.Mapped = 6, rip.Is4In6()
		}
		l.SAddr, l.DAddr = lip.String(), rip.String()
		var evs []TracerLine
		add := func(ts int64, typ string) {
			if !in(ts) {
				return
			}
			if pid == 0 {
				unknown++
				return
			}
			e := l
			e.TS, e.Type = ts, typ
			evs = append(evs, e)
		}
		switch {
		case dir == "active" && first == bpfSynSent && est != 0:
			add(est, "C")
		case dir == "passive" && first == bpfSynRecv:
			add(openTS, "A")
		}
		if ownerUntil != 0 && lport != 0 && rport != 0 && !lip.IsUnspecified() && !rip.IsUnspecified() {
			handshake := (first == bpfSynSent || first == bpfSynRecv) && (est == 0 || est > ownerUntil)
			// Still in the handshake at the close: no X, unless the kernel
			// closed it first (a reset, or a close before the application's).
			if !handshake || first == bpfSynSent && (resets > 0 || closeTS != 0 && closeTS < ownerUntil) {
				add(ownerUntil, "X")
			}
		}
		out = append(out, evs...)
	}
	if err := q.Err(); err != nil {
		return nil, 0, err
	}
	order := map[string]int{"C": 0, "A": 1, "X": 2}
	slices.SortStableFunc(out, func(a, b TracerLine) int {
		return cmp.Or(cmp.Compare(a.TS, b.TS), cmp.Compare(a.conn, b.conn), cmp.Compare(order[a.Type], order[b.Type]))
	})
	return out, unknown, nil
}

// TCP states in tcp_conns (the kernel's numbers).
const (
	bpfSynSent = 2
	bpfSynRecv = 3
)

// TracerOpts are tcptracer's options.
type TracerOpts struct {
	Timestamp, Verbose bool
	PID                int    // -p; 0: every process
	NetNS              uint64 // -N; 0: every namespace (and the NETNS column with -v)
	IP                 int    // -4, -6; 0: both
}

// FilterTracer applies -p, -N, -4 and -6 as tcptracer's kernel side does.
// Without -6 an IPv6 socket connecting to an IPv4-mapped address has no C:
// tcp_v6_connect calls tcp_v4_connect, whose kretprobe takes the socket
// from tcptracer's map first and files it under the IPv4 tuple, which the
// IPv6 socket's ESTABLISHED never matches. With -6 the IPv4 probes are not
// attached and the C is printed (in the IPv6 form). -4 and -6 select the
// socket's family: a mapped connection is IPv6.
func FilterTracer(lines []TracerLine, o TracerOpts) []TracerLine {
	var out []TracerLine
	for _, l := range lines {
		switch {
		case o.PID != 0 && l.PID != o.PID,
			o.NetNS != 0 && l.NetNS != o.NetNS,
			o.IP != 0 && l.IP != o.IP,
			o.IP != 6 && l.Mapped && l.Type == "C":
			continue
		}
		out = append(out, l)
	}
	return out
}

// PrintTcptracer prints tcptracer's output (the same in BCC 0.18 to 0.36).
// -t counts from the first event shown: seconds, or nanoseconds with -v (the
// recording's times are milliseconds).
func PrintTcptracer(w io.Writer, lines []TracerLine, o TracerOpts) {
	fmt.Fprintln(w, "Tracing TCP established connections. Ctrl-C to end.")
	var b strings.Builder
	if o.Verbose {
		if o.Timestamp {
			fmt.Fprintf(&b, "%-14s", "TIME(ns)")
		}
		fmt.Fprintf(&b, "%-12s %-6s %-16s %-2s %-16s %-16s %-6s %-7s", "TYPE", "PID", "COMM", "IP", "SADDR", "DADDR", "SPORT", "DPORT")
		if o.NetNS == 0 {
			fmt.Fprintf(&b, "%-8s", "NETNS")
		}
	} else {
		if o.Timestamp {
			fmt.Fprintf(&b, "%-9s", "TIME(s)")
		}
		fmt.Fprintf(&b, "%-2s %-6s %-16s %-2s %-16s %-16s %-6s %-6s", "T", "PID", "COMM", "IP", "SADDR", "DADDR", "SPORT", "DPORT")
	}
	fmt.Fprintln(w, b.String())
	verbose := map[string]string{"C": "connect", "A": "accept", "X": "close"}
	for _, l := range lines {
		b.Reset()
		if o.Timestamp {
			if o.Verbose {
				fmt.Fprintf(&b, "%-14d", (l.TS-lines[0].TS)*1e6)
			} else {
				fmt.Fprintf(&b, "%-9.3f", float64(l.TS-lines[0].TS)/1000)
			}
		}
		if o.Verbose {
			fmt.Fprintf(&b, "%-12s ", verbose[l.Type])
		} else {
			fmt.Fprintf(&b, "%-2s ", l.Type)
		}
		sa, da := l.SAddr, l.DAddr
		if l.IP == 6 {
			sa, da = "["+sa+"]", "["+da+"]"
		}
		fmt.Fprintf(&b, "%-6d %-16s %-2d %-16s %-16s %-6d %-6d", l.PID, l.Comm, l.IP, sa, da, l.SPort, l.DPort)
		if o.Verbose && o.NetNS == 0 {
			fmt.Fprintf(&b, " %-8d", l.NetNS)
		}
		fmt.Fprintln(w, b.String())
	}
}
