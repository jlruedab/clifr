// clifr nethogs: nethogs's screen and its trace mode (nethogs -t) from the
// per-process TCP traffic clifrd records (proc_net, schema 21). The screen's
// layout, the units, the column widths, the truncation of names, the sort and
// which processes a refresh lists follow nethogs's code (src/cui.cpp,
// src/process.cpp, src/connection.cpp of nethogs 0.8.6 to 0.8.8, Copyright (c)
// 2004-2011 Arnout Engelen and contributors, GPL-2.0-or-later;
// packaging/notices/nethogs.txt).

package query

import (
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"

	"clifr/internal/store"
)

// NethogsOpts are nethogs's options clifr takes.
type NethogsOpts struct {
	Trace    bool     // -t
	Mode     int      // -v: 0 kB/s, 1 kB, 2 bytes, 3 MB, 4 MB/s, 5 GB/s
	SortSent bool     // -s
	Cmdline  bool     // -l
	Basename bool     // -b
	All      bool     // -a: loopback too
	PIDs     []int    // -P
	Devices  []string // the devices named (none: all but loopback)
	Release  int      // NethogsRelease: 85 (32-bit totals), 87, 88
}

// NethogsLine is one process of a refresh.
type NethogsLine struct {
	PID       int     `json:"pid"`
	StartTime int64   `json:"start_time"` // ms; 0 for unknown TCP
	UID       int     `json:"uid"`
	User      string  `json:"user"`
	Program   string  `json:"program"`
	Args      string  `json:"args"`
	Dev       string  `json:"dev"`
	Sent      float32 `json:"sent"`
	Received  float32 `json:"received"`
	Unit      string  `json:"unit"`
	TS        int64   `json:"-"`
	From      int64   `json:"-"`

	hasArgs bool // nethogs has a command line for it (not for unknown TCP)
	seen    int64
}

// NethogsScreen is one refresh: the interval (From, TS].
type NethogsScreen struct {
	TS, From int64
	Lines    []NethogsLine
}

const (
	nethogsConnTimeoutMS = 50 * 1000 // CONNTIMEOUT: an idle connection is dropped
	nethogsUnknown       = "unknown TCP"
)

// nethogsDivisor is what a view mode divides bytes by, and whether it is a
// rate (per second).
func nethogsDivisor(mode int) (float64, bool) {
	switch mode {
	case 0:
		return 1 << 10, true
	case 1:
		return 1 << 10, false
	case 2:
		return 1, false
	case 3:
		return 1 << 20, false
	case 4:
		return 1 << 20, true
	default:
		return 1 << 30, true
	}
}

// NethogsUnit is the unit a view mode's values are in, as the release prints
// it (padded to 6).
func NethogsUnit(mode int, st ToolStyle) string {
	if nethogsOld(st) {
		return [...]string{"KB/sec", "KB    ", "B     ", "MB    ", "MB/sec", "GB/sec"}[mode]
	}
	return [...]string{"kB/s  ", "kB    ", "bytes ", "MB    ", "MB/s  ", "GB/s  "}[mode]
}

// nethogsOld: before 0.8.8 (the old unit names, the DEV column always 5 wide).
func nethogsOld(st ToolStyle) bool { return NethogsRelease(st) < 88 }

// NethogsVersion is the version in the screen's caption, as the build has it
// (Debian's and Ubuntu's add the package revision).
func NethogsVersion(st ToolStyle) string {
	if st.Nethogs != "" {
		return st.Nethogs
	}
	return "0.8.8-1"
}

// NethogsRelease is the release's behaviour: 85 (0.8.5: no -l, -b, -P;
// view modes 0 to 3; names cut at both ends; 32-bit totals), 86 (0.8.6: no
// -b), 87 (0.8.7), 88 (0.8.8).
func NethogsRelease(st ToolStyle) int {
	v := NethogsVersion(st)
	for _, r := range []string{"0.8.5", "0.8.6", "0.8.7"} {
		if strings.HasPrefix(v, r) {
			return 80 + int(r[4]-'0')
		}
	}
	return 88
}

// nethogsHeaderBytes is the size of a segment's headers as nethogs counts a
// packet on dev (libpcap's length: the link header, IP and TCP with
// timestamps, Linux's default): 14 bytes of Ethernet header on Ethernet, Wi-Fi
// in managed mode and loopback, none on tun, WireGuard and other devices
// without a link header.
func nethogsHeaderBytes(linkType map[string]int32, dev string, family uint8) int64 {
	h := int64(20 + 32)
	if family == 6 {
		h = 40 + 32
	}
	switch linkType[dev] {
	case 1, 772: // ARPHRD_ETHER, ARPHRD_LOOPBACK
		h += 14
	}
	return h
}

// NethogsTraffic reports how the recording at t has the traffic counters:
// "sample", "close" (at connections' closes only), "off" or "" (not recorded:
// before schema 21).
func NethogsTraffic(db *store.DB, t int64) string { return MetaAt(db, "tcp_traffic", t) }

type nethogsKey struct {
	pid   int
	start int64
}

type nethogsProc struct {
	listed     bool
	seen, last int64
	dev        string
	tx, rx     int64 // since the first refresh, in bytes as nethogs counts them
	itx, irx   int64 // in the current interval
}

// Nethogs computes the refreshes ending at ts: the first is nethogs's first
// (nothing counted yet), each later one the interval since the previous one.
func Nethogs(db *store.DB, ts []int64, o NethogsOpts) ([]NethogsScreen, error) {
	end := ts[len(ts)-1]
	linkType := map[string]int32{}
	lrows, err := db.Query(`SELECT name, arg_max(type, ts) FROM links WHERE ts <= ? GROUP BY name`, end)
	if err == nil {
		for lrows.Next() {
			var n string
			var t int32
			if lrows.Scan(&n, &t) == nil {
				linkType[n] = t
			}
		}
		lrows.Close()
	}
	keep := func(dev string) bool {
		if len(o.Devices) > 0 {
			return slices.Contains(o.Devices, dev) && (o.All || dev != "lo")
		}
		return o.All || dev != "lo"
	}
	watched := func(pid int) bool { return len(o.PIDs) == 0 || slices.Contains(o.PIDs, pid) }

	rows, err := db.Query(`SELECT ts, pid, start_time, COALESCE(ifname, ''), family, tx_bytes, rx_bytes, tx_segs, rx_segs
		FROM proc_net WHERE ts > ? AND ts <= ? ORDER BY ts, pid, start_time, ifname`, ts[0], end)
	if err != nil {
		return nil, err
	}
	type rec struct {
		ts     int64
		key    nethogsKey
		dev    string
		tx, rx int64
	}
	var recs []rec
	for rows.Next() {
		var r rec
		var fam uint8
		var tb, rb, tsg, rsg int64
		if err := rows.Scan(&r.ts, &r.key.pid, &r.key.start, &r.dev, &fam, &tb, &rb, &tsg, &rsg); err != nil {
			rows.Close()
			return nil, err
		}
		if !keep(r.dev) {
			continue
		}
		if r.key.pid == 0 || !watched(r.key.pid) {
			// nethogs -P puts other processes' connections in unknown TCP.
			r.key = nethogsKey{}
		}
		h := nethogsHeaderBytes(linkType, r.dev, fam)
		r.tx, r.rx = tb+tsg*h, rb+rsg*h
		recs = append(recs, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	procs := map[nethogsKey]*nethogsProc{{}: {listed: true, seen: -1 << 62}}
	div, rate := nethogsDivisor(o.Mode)
	screens := []NethogsScreen{{TS: ts[0], From: ts[0], Lines: []NethogsLine{{Program: nethogsUnknown}}}}
	i := 0
	for k := 1; k < len(ts); k++ {
		for _, p := range procs {
			p.itx, p.irx = 0, 0
		}
		for ; i < len(recs) && recs[i].ts <= ts[k]; i++ {
			r := recs[i]
			p := procs[r.key]
			if p == nil {
				p = &nethogsProc{}
				procs[r.key] = p
			}
			if !p.listed {
				// A process (again) known: nethogs adds it to the front of its
				// list, with the device of its first connection.
				p.listed, p.seen, p.dev, p.tx, p.rx = true, r.ts, r.dev, 0, 0
			}
			p.last = r.ts
			p.tx += r.tx
			p.rx += r.rx
			p.itx += r.tx
			p.irx += r.rx
		}
		secs := float64(ts[k]-ts[k-1]) / 1000
		var lines []NethogsLine
		for key, p := range procs {
			if !p.listed {
				continue
			}
			if rate && key != (nethogsKey{}) && p.last <= ts[k-1]-nethogsConnTimeoutMS {
				// Its connections were dropped at the previous refresh
				// (idle CONNTIMEOUT): removed now.
				p.listed = false
				continue
			}
			l := NethogsLine{PID: key.pid, StartTime: key.start, Dev: p.dev, seen: p.seen, TS: ts[k], From: ts[k-1]}
			if rate {
				l.Sent, l.Received = float32(float64(p.itx)/secs/div), float32(float64(p.irx)/secs/div)
			} else if o.Release == 85 {
				// 0.8.5 sums in u_int32_t.
				l.Sent, l.Received = float32(float64(uint32(p.tx))/div), float32(float64(uint32(p.rx))/div)
			} else {
				l.Sent, l.Received = float32(float64(p.tx)/div), float32(float64(p.rx)/div)
			}
			lines = append(lines, l)
		}
		screens = append(screens, NethogsScreen{TS: ts[k], From: ts[k-1], Lines: lines})
	}
	if err := nethogsNames(db, screens); err != nil {
		return nil, err
	}
	for s := range screens {
		ls := screens[s].Lines
		// nethogs's list: the newest process first, unknown TCP last; its
		// sort (glibc's qsort, a merge sort) keeps that order among equals.
		sort.SliceStable(ls, func(a, b int) bool {
			if ls[a].seen != ls[b].seen {
				return ls[a].seen > ls[b].seen
			}
			return ls[a].PID > ls[b].PID
		})
		sort.SliceStable(ls, func(a, b int) bool {
			if o.SortSent {
				return ls[a].Sent > ls[b].Sent
			}
			return ls[a].Received > ls[b].Received
		})
		for j := range ls {
			ls[j].TS, ls[j].From = screens[s].TS, screens[s].From
		}
	}
	return screens, nil
}

// nethogsNames fills in each line's program, arguments and owner: argv[0] and
// the rest of the command line, as nethogs splits /proc/PID/cmdline, and the
// effective uid (the owner of /proc/PID).
func nethogsNames(db *store.DB, screens []NethogsScreen) error {
	keys := map[nethogsKey]bool{}
	for _, s := range screens {
		for _, l := range s.Lines {
			if l.PID != 0 {
				keys[nethogsKey{l.PID, l.StartTime}] = true
			}
		}
	}
	type info struct {
		uid           int
		program, args string
	}
	infos := map[nethogsKey]info{}
	if len(keys) > 0 {
		var conds []string
		for k := range keys {
			conds = append(conds, fmt.Sprintf("(%d,%d)", k.pid, k.start))
		}
		rows, err := db.Query(`SELECT pid, start_time, uid, comm, COALESCE(cmdline, ''), COALESCE(argv0_len, 0)
			FROM processes WHERE (pid, start_time) IN (` + strings.Join(conds, ",") + `) ORDER BY first_seen`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var k nethogsKey
			var in info
			var comm, cmd string
			var a0 int
			if err := rows.Scan(&k.pid, &k.start, &in.uid, &comm, &cmd, &a0); err != nil {
				rows.Close()
				return err
			}
			in.program, in.args = splitArgv0(cmd, a0)
			infos[k] = in
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	for s := range screens {
		for j := range screens[s].Lines {
			l := &screens[s].Lines[j]
			if l.PID == 0 {
				l.Program, l.UID = nethogsUnknown, 0
			} else if in, ok := infos[nethogsKey{l.PID, l.StartTime}]; ok {
				l.Program, l.Args, l.UID, l.hasArgs = in.program, in.args, in.uid, true
			} else {
				l.hasArgs = true
			}
			l.User = UserName(l.UID, false)
		}
	}
	return nil
}

// splitArgv0 splits a recorded command line into argv[0] and the arguments
// (joined by spaces); argv0Len 0 = unknown: up to the first space.
func splitArgv0(cmd string, argv0Len int) (string, string) {
	if argv0Len > 0 && argv0Len <= len(cmd) {
		return cmd[:argv0Len], strings.TrimPrefix(cmd[argv0Len:], " ")
	}
	a, b, _ := strings.Cut(cmd, " ")
	return a, b
}

// NethogsShown is the lines of the screens printed (with --json): the first
// screen too when there is more than one.
func NethogsShown(screens []NethogsScreen, o NethogsOpts, st ToolStyle) []NethogsLine {
	var out []NethogsLine
	unit := strings.TrimSpace(NethogsUnit(o.Mode, st))
	for _, s := range screens {
		for _, l := range s.Lines {
			l.Unit = unit
			out = append(out, l)
		}
	}
	return out
}

// PrintNethogs prints the screens: nethogs -t's refreshes, or the screen as
// text, width columns wide.
func PrintNethogs(w io.Writer, screens []NethogsScreen, o NethogsOpts, st ToolStyle, width int) {
	for si, s := range screens {
		if o.Trace {
			printNethogsTrace(w, s, o)
			continue
		}
		if si > 0 {
			fmt.Fprintln(w)
		}
		printNethogsScreen(w, s, o, st, width)
	}
}

// printNethogsTrace is show_trace: Line::log for each process. nethogs's
// "Unknown connection:" lines are not printed.
func printNethogsTrace(w io.Writer, s NethogsScreen, o NethogsOpts) {
	fmt.Fprint(w, "\nRefreshing:\n")
	for _, l := range s.Lines {
		name := nethogsOneLine(l.Program)
		if o.Cmdline && l.hasArgs {
			name += " " + nethogsOneLine(l.Args)
		}
		fmt.Fprintf(w, "%s/%d/%d\t%s\t%s\n", name, l.PID, l.UID, cppFloat(l.Sent), cppFloat(l.Received))
	}
}

// nethogsOneLine replaces the line breaks and tabs of a name or command line
// with '?': nethogs prints them as they are, so a process could forge another
// one's line. (The other control characters are replaced on the way out.)
func nethogsOneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r == '\r' || r == '\v' || r == '\f' {
			return '?'
		}
		return r
	}, s)
}

// cppFloat is a float as C++'s ostream prints it by default (%g, 6 digits).
func cppFloat(f float32) string {
	return strconv.FormatFloat(float64(f), 'g', 6, 64)
}

// nethogsCanvas is a screen line: text put at columns, as curses does.
type nethogsCanvas []byte

func (c *nethogsCanvas) put(col int, s string) int {
	for len(*c) < col+len(s) {
		*c = append(*c, ' ')
	}
	copy((*c)[col:], s)
	return col + len(s)
}

func (c nethogsCanvas) String(width int) string {
	if len(c) > width {
		c = c[:width]
	}
	return strings.TrimRight(string(c), " ")
}

// printNethogsScreen is show_ncurses, without a screen height: every process.
func printNethogsScreen(w io.Writer, s NethogsScreen, o NethogsOpts, st ToolStyle, cols int) {
	fmt.Fprintf(w, "NetHogs version %s\n", NethogsVersion(st))
	if cols < 62 {
		fmt.Fprint(w, "The terminal is too narrow! Please make it wider.\nI'll wait...\n")
		return
	}
	cols = min(cols, 512) // PROGNAME_WIDTH
	devlen := 5
	if !nethogsOld(st) {
		for _, l := range s.Lines {
			devlen = max(devlen, len(l.Dev))
		}
		devlen = min(devlen, 15)
	}
	proglen := max(cols-50-devlen, 2)
	fmt.Fprintln(w)
	header := fmt.Sprintf("    PID USER     %-*.*s  %-*.*s       SENT      RECEIVED       ", proglen, proglen, "PROGRAM", devlen, devlen, "DEV")
	if NethogsRelease(st) == 85 {
		header = fmt.Sprintf("    PID USER     %-*.*s  DEV        SENT      RECEIVED       ", proglen, proglen, "PROGRAM")
	}
	fmt.Fprintln(w, nethogsCanvas(header).String(cols))
	unit := NethogsUnit(o.Mode, st)
	var sent, recv float64
	for _, l := range s.Lines {
		var c nethogsCanvas
		if l.PID == 0 {
			c.put(6, "?")
		} else {
			c.put(0, fmt.Sprintf("%7d", l.PID))
		}
		user := l.User
		if len(user) >= 8 {
			user = user[:6] + ".."
		}
		c.put(8, user)
		nethogsProgram(&c, 17, l, o, proglen, NethogsRelease(st))
		devCol := 17 + proglen + 2
		c.put(devCol, l.Dev)
		sentCol := devCol + devlen + 1
		c.put(sentCol, fmt.Sprintf("%11.3f", l.Sent))
		c.put(sentCol+12, fmt.Sprintf("%11.3f", l.Received))
		c.put(sentCol+24, unit)
		fmt.Fprintln(w, c.String(cols))
		sent += float64(l.Sent)
		recv += float64(l.Received)
	}
	fmt.Fprintln(w)
	var c nethogsCanvas
	c.put(0, fmt.Sprintf("  TOTAL        %-*.*s %-*.*s    %11.3f %11.3f ", proglen, proglen, "", devlen, devlen, "", sent, recv))
	c.put(cols-6, unit)
	fmt.Fprintln(w, c.String(cols))
}

// nethogsProgram is mvaddstr_truncate_cmdline (0.8.5:
// mvaddstr_truncate_leading, which drops the first two characters and cuts
// the end).
func nethogsProgram(c *nethogsCanvas, col int, l NethogsLine, o NethogsOpts, maxLen, release int) {
	prog := nethogsOneLine(l.Program)
	l.Args = nethogsOneLine(l.Args)
	if release == 85 {
		if len(prog) < maxLen {
			c.put(col, prog)
		} else {
			c.put(c.put(col, ".."), prog[2:maxLen])
		}
		return
	}
	if o.Basename {
		prog = prog[strings.LastIndexByte(prog, '/')+1:]
	}
	maxCmd := 0
	if len(prog) > maxLen {
		c.put(c.put(col, prog[:maxLen-2]), "..")
	} else {
		c.put(col, prog)
		maxCmd = maxLen - len(prog) - 1
	}
	if !o.Cmdline || !l.hasArgs {
		return
	}
	at := col + len(prog) + 1
	if len(l.Args)+1 > maxCmd {
		if maxCmd >= 3 {
			c.put(c.put(at, l.Args[:maxCmd-3]), "..")
		}
	} else {
		c.put(at, l.Args)
	}
}

// nethogsReadSlackMS: how far around a window NethogsUnread looks for the
// reads before and after it (clifrd skips at most 9 samples between two).
const nethogsReadSlackMS = 600_000

// NethogsUnread reports how many of the bounds ts (process samples) were
// samples at which the recorder did not read the open connections' traffic
// counters (clifrd spaces the reads out where they keep taking over 15 ms: a
// connection's traffic then falls in the interval of the next read or its
// close), and the longest time between two reads among the bounds' samples
// (ms), reads up to nethogsReadSlackMS around the bounds included. Zero where
// every bound was a read or the recording does not say (recorder_stats
// tcp_traffic_reads).
func NethogsUnread(db *store.DB, ts []int64) (unread int, gapMS int64) {
	rows, err := db.Query(`SELECT ts, events FROM recorder_stats WHERE source = 'tcp_traffic_reads' AND ts >= ? AND ts <= ? ORDER BY ts`,
		ts[0]-nethogsReadSlackMS, ts[len(ts)-1]+nethogsReadSlackMS)
	if err != nil {
		return 0, 0
	}
	defer rows.Close()
	read := map[int64]bool{}
	var prev int64
	for rows.Next() {
		var t, n int64
		if rows.Scan(&t, &n) != nil {
			return 0, 0
		}
		read[t] = n > 0
		if n > 0 {
			if prev != 0 {
				gapMS = max(gapMS, t-prev)
			}
			prev = t
		}
	}
	for _, t := range ts {
		if r, ok := read[t]; ok && !r {
			unread++
		}
	}
	if unread == 0 {
		gapMS = 0
	}
	return unread, gapMS
}
