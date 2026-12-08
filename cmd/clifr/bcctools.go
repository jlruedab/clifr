package main

import (
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"clifr/internal/query"
)

// BCC's execsnoop, tcpconnect, tcpaccept and tcptracer over a recorded range
// (query/bcc.go follows their code).

// bccRefused are options of BCC's tools that need what clifr did not record
// or a live BPF map.
var bccRefused = []struct{ key, why string }{
	{"dns", "-d (the DNS query before a connect) is not recorded"},
	{"cgroupmap", "--cgroupmap takes a live BPF map: use --cgroup PATH or --container NAME (the recorded cgroups)"},
	{"mntnsmap", "--mntnsmap takes a live BPF map: use --mntns INODE or --container NAME (the recorded mount namespaces)"},
}

func bccCheck(name string, p parsed, c *runCtx) error {
	for _, r := range bccRefused {
		if p.has(r.key) {
			return fmt.Errorf("%s: %s", name, r.why)
		}
	}
	if len(p.pos) > 0 {
		return fmt.Errorf("%s: unexpected argument %q", name, p.pos[0])
	}
	if !c.w.IsRange() {
		return fmt.Errorf("%s: traces a period: use --since and --until", name)
	}
	return nil
}

func bccInt(name, opt, v string) (int, error) {
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s: bad %s %q", name, opt, v)
	}
	return n, nil
}

func bccPorts(name, v string) ([]int, error) {
	var out []int
	for _, f := range strings.Split(v, ",") {
		n, err := strconv.Atoi(f)
		if err != nil || n < 0 || n > 65535 {
			return nil, fmt.Errorf("%s: bad port %q", name, f)
		}
		out = append(out, n)
	}
	return out, nil
}

var bccMapOpts = []opt{
	{long: "cgroupmap", arg: "MAP", help: "refused: takes a live BPF map (see --cgroup, --container)"},
	{long: "mntnsmap", arg: "MAP", help: "refused: takes a live BPF map (see --mntns, --container)"},
	{long: "cgroup", arg: "PATH", help: "clifr's: only processes in this cgroup or below it (a path as systemd-cgls shows it)"},
	{long: "mntns", arg: "INODE", help: "clifr's: only processes in this mount namespace (lsns -t mnt)"},
	{long: "container", arg: "NAME|ID", help: "clifr's: only processes in this container (as ps --container)"},
}

// bccScopeNote is the notes' paragraph on the stand-ins for the map options.
var bccScopeNote = []string{
	"--cgroup, --mntns and --container stand in for BCC's --cgroupmap and --mntnsmap (BPF maps a",
	"live tracer reads) from the recorded cgroups and mount namespaces: a process's are read when",
	"clifrd first samples it; one that lived between samples takes its nearest sampled ancestor's",
	"(not through PID 1: systemd moves a child into its unit's cgroup), and a header line counts",
	"those and the lines left out for want of one. --cgroup takes the cgroups below PATH too.",
}

// bccScope reads --cgroup, --mntns and --container (inactive when none).
func bccScope(name string, p parsed, c *runCtx) (query.ScopeFilter, string, error) {
	var f query.ScopeFilter
	var what []string
	if v, ok := p.set["cgroup"]; ok {
		if !strings.HasPrefix(v, "/") {
			return f, "", fmt.Errorf("%s: --cgroup %q: a path from the hierarchy's root, such as /system.slice/nginx.service", name, v)
		}
		f.Cgroup = v
		what = append(what, "cgroup")
	}
	if v, ok := p.set["mntns"]; ok {
		n, err := query.ParseMntNS(v)
		if err != nil {
			return f, "", fmt.Errorf("%s: --mntns: %w", name, err)
		}
		f.MntNS = n
		what = append(what, "mount namespace")
	}
	if v, ok := p.set["container"]; ok {
		test, label, err := query.ContainerFilter(c.db, c.w.From, c.w.To, v)
		if err != nil {
			return f, "", fmt.Errorf("%s: %w", name, err)
		}
		f.Container = test
		c.header("%s: %s", name, label)
		if len(what) == 0 || what[0] != "cgroup" {
			what = append([]string{"cgroup"}, what...)
		}
	}
	return f, strings.Join(what, " and "), nil
}

// keepScope filters lines by the process (pid at ts) of each, with the
// header line of the counts.
func keepScope[T any](c *runCtx, name string, p parsed, lines []T, of func(T) (int, int64)) ([]T, error) {
	f, what, err := bccScope(name, p, c)
	if err != nil || !f.Active() {
		return lines, err
	}
	sc, err := query.LoadProcScope(c.db, c.w.From, c.w.To)
	if err != nil {
		return nil, err
	}
	var n query.ScopeCount
	out := lines[:0:0]
	for _, l := range lines {
		pid, ts := of(l)
		if f.Keep(sc, pid, ts, &n) {
			out = append(out, l)
		}
	}
	if note := n.Note(what); note != "" {
		c.header("%s: %s", name, note)
	}
	return out, nil
}

func execsnoopTool() *tool {
	return &tool{
		name:     "execsnoop",
		synopsis: "[-T] [-t] [-x] [-U] [-C] [-q] [-M] [-u USER] [-n NAME] [-l LINE] [-P PPID] [--max-args N]",
		about:    "new processes' execs as BCC's execsnoop prints them",
		opts: append([]opt{
			{short: 'T', long: "time", help: "the time (HH:MM:SS) in front of every line"},
			{short: 't', long: "timestamp", help: "seconds since --since in front of every line"},
			{short: 'x', long: "fails", help: "failed execs too (RET: the error, -2 = ENOENT)"},
			{short: 'u', long: "uid", arg: "USER", help: "only this user's execs (a name or a UID; 0 means every user, as in execsnoop)"},
			{short: 'q', long: "quote", help: "each argument in double quotes"},
			{short: 'n', long: "name", arg: "NAME", help: "only commands whose name matches this regular expression"},
			{short: 'l', long: "line", arg: "LINE", help: "only commands whose arguments match this regular expression"},
			{short: 'U', long: "print-uid", help: "the UID column"},
			{short: 'C', long: "print-cpu", help: "the CPU column (BCC 0.36's layout)"},
			{short: 'M', long: "print-pcomm", help: "the parent's command name column (BCC 0.36's layout)"},
			{long: "max-args", arg: "N", help: "arguments shown: the file name and N-1 more (default 20)"},
			{short: 'P', long: "ppid", arg: "PPID", help: "only execs whose parent is PPID"},
		}, bccMapOpts...),
		window: true,
		notes: append([]string{
			"BCC's execsnoop (the tool every distribution packages as execsnoop or execsnoop-bpfcc) as the",
			"recorded host's release prints it: 0.36 (RHEL 9; 0.35 the same), 0.29 (Ubuntu 24.04), 0.25",
			"(RHEL 8), 0.18 (Ubuntu 22.04: PID 6 wide). One line per exec in --since .. --until, also each",
			"exec of a process that a later exec replaced (sh -c 'exec env X=1 prog': three lines; recorded",
			"since schema 17, before only the last). ARGS: the file name given to execve, then the",
			"arguments, as execsnoop collects them: at most --max-args fields and each cut to 128 bytes;",
			"when that many exist, execsnoop's \"...\" marker, which it fails to read: an empty argument.",
			"-x adds the execs that failed (recorded since schema 18): RET is the error (-2: no such file;",
			"a command run through a PATH search fails once per directory before it runs), COMM and PID",
			"the process that called execve; their arguments as execsnoop reads them, at most 20 (the",
			"default --max-args: a larger one shows no more of them) of 127 bytes. -C: the CPU the exec",
			"returned on (recorded since schema 18, \"?\" before; -C and -M are BCC 0.35's, printed in its",
			"layout whatever the release). COMM is the name the exec set; PPID the",
			"parent at the exec for a replaced exec, the parent last recorded otherwise. -n matches the",
			"name only (as execsnoop does, whatever its help says), -l the arguments joined by spaces.",
			"-q: the arguments' boundaries are recorded for replaced execs whose arguments hold spaces",
			"or are empty; others are split at spaces (a header line says so). -t counts from --since.",
		}, bccScopeNote...),
		examples: []string{`clifr --since "02:00" --until "02:05" "execsnoop -T -U"`,
			`clifr --since "02:00" --until "03:00" "execsnoop -l backup -q"`},
		prepare: func(p parsed, c *runCtx) (func() error, error) {
			const name = "execsnoop"
			if err := bccCheck(name, p, c); err != nil {
				return nil, err
			}
			o := query.ExecsnoopOpts{Time: p.has("time"), Timestamp: p.has("timestamp"), PrintUID: p.has("print-uid"),
				Quote: p.has("quote"), PrintPComm: p.has("print-pcomm"), Fails: p.has("fails"), PrintCPU: p.has("print-cpu"), MaxArgs: 20}
			var err error
			if v, ok := p.set["max-args"]; ok {
				if o.MaxArgs, err = bccInt(name, "--max-args", v); err != nil || o.MaxArgs < 1 {
					return nil, fmt.Errorf("%s: bad --max-args %q", name, v)
				}
			}
			if v, ok := p.set["ppid"]; ok {
				if o.PPID, err = bccInt(name, "PPID", v); err != nil {
					return nil, err
				}
			}
			for k, re := range map[string]**regexp.Regexp{"name": &o.Name, "line": &o.Line} {
				if v, ok := p.set[k]; ok {
					if *re, err = regexp.Compile(v); err != nil {
						return nil, fmt.Errorf("%s: --%s: %w", name, k, err)
					}
				}
			}
			return func() error {
				if v, ok := p.set["uid"]; ok {
					if _, err := query.LoadUsers(c.db, c.w.To); err != nil {
						return err
					}
					uid, err := strconv.Atoi(v)
					if err != nil {
						var known bool
						if uid, known = query.UserID(v); !known {
							return fmt.Errorf("%s: %q is not valid UID or user entry", name, v)
						}
					}
					o.UID = uid
				}
				lines, err := query.Execs(c.db, c.w.From, c.w.To, o.PrintPComm, o.Fails)
				if err != nil {
					return err
				}
				lines = query.ExecsnoopFilter(lines, o)
				if lines, err = keepScope(c, name, p, lines, func(l query.ExecLine) (int, int64) { return l.PID, l.TS }); err != nil {
					return err
				}
				c.header("execsnoop: %d execs, %s .. %s", len(lines), query.FormatMS(c.w.From), query.FormatMS(c.w.To))
				schema := query.MetaAt(c.db, "schema_version", c.w.From)
				if schema == "" { // --since before the first run
					schema = query.MetaAt(c.db, "schema_version", c.w.To)
				}
				if v, _ := strconv.Atoi(schema); v < 17 {
					c.header("execsnoop: recorded before schema 17: only each process's last exec (a process that exec'd again shows once)")
				}
				if v, _ := strconv.Atoi(schema); v < 18 && (o.Fails || o.PrintCPU) {
					c.header("execsnoop: recorded before schema 18: no failed execs (-x) and no CPU (-C: \"?\")")
				}
				if o.MaxArgs > 20 && o.Fails {
					for _, l := range lines {
						if l.More {
							c.header("execsnoop: --max-args %d: clifrd reads a failed exec's first 20 arguments only", o.MaxArgs)
							break
						}
					}
				}
				if o.Quote {
					for _, l := range lines {
						if !l.Exact {
							c.header("execsnoop: -q: argument boundaries are recorded only where an argument holds a space or is empty, for replaced execs; the others are split at spaces")
							break
						}
					}
				}
				if n := query.BudgetNote(c.db, c.w.From, c.w.To, "processes"); n != "" {
					c.header("%s", n)
				}
				st := query.StyleAt(c.db, c.w.To)
				return c.emit(lines, func(i int) rowMeta { return rowMeta{TS: lines[i].TS, From: c.w.From, To: c.w.To} },
					func(w io.Writer) { query.PrintExecsnoop(w, lines, o, st.Bcc, c.w.From, query.BccClock) })
			}, nil
		},
	}
}

// tcpRun reads the connects or accepts of the window, with the headers both
// tools share.
func tcpRun(c *runCtx, name string, p parsed, connect bool, f query.TCPFilter) ([]query.TCPLine, error) {
	lines, unknown, err := query.TCPEvents(c.db, c.w.From, c.w.To, connect)
	if err != nil {
		return nil, err
	}
	lines = query.FilterTCP(lines, f, !connect)
	if lines, err = keepScope(c, name, p, lines, func(l query.TCPLine) (int, int64) { return l.PID, l.TS }); err != nil {
		return nil, err
	}
	what := "connects"
	if !connect {
		what = "accepts"
	}
	c.header("%s: %d %s, %s .. %s", name, len(lines), what, query.FormatMS(c.w.From), query.FormatMS(c.w.To))
	return lines, tcpNotes(c, name, unknown)
}

// tcpNotes: the header lines and checks the TCP tools share.
func tcpNotes(c *runCtx, name string, unknown int) error {
	if unknown > 0 {
		c.header("%s: %d more without a known process (not owned by one, or opened before its owner was seen) left out", name, unknown)
	}
	if query.MetaAt(c.db, "tcp", c.w.From) == "sample" {
		return fmt.Errorf("%s: recorded with --tcp sample: TCP connections were sampled, not traced", name)
	}
	if n := query.BudgetNote(c.db, c.w.From, c.w.To, "tcp"); n != "" {
		c.header("%s", n)
	}
	return nil
}

func tcpFilterOpts(name string, p parsed) (query.TCPFilter, error) {
	f := query.TCPFilter{UID: -1}
	var err error
	if v, ok := p.set["pid"]; ok {
		if f.PID, err = bccInt(name, "PID", v); err != nil {
			return f, err
		}
	}
	if v, ok := p.set["port"]; ok {
		if f.Ports, err = bccPorts(name, v); err != nil {
			return f, err
		}
	}
	if p.has("ipv4") && p.has("ipv6") {
		return f, fmt.Errorf("%s: -4 and -6 exclude each other", name)
	}
	if p.has("ipv4") {
		f.IP = 4
	} else if p.has("ipv6") {
		f.IP = 6
	}
	return f, nil
}

func tcpconnectTool() *tool {
	return &tool{
		name:     "tcpconnect",
		synopsis: "[-t] [-U] [-L] [-c] [-p PID] [-P PORT[,...]] [-4|-6] [-u UID]",
		about:    "TCP connects as BCC's tcpconnect prints them",
		opts: append([]opt{
			{short: 't', long: "timestamp", help: "seconds since the first connect shown"},
			{short: 'p', long: "pid", arg: "PID", help: "only this process's connects"},
			{short: 'P', long: "port", arg: "PORT[,...]", help: "only connects to these ports"},
			{short: '4', long: "ipv4", help: "only IPv4"},
			{short: '6', long: "ipv6", help: "only IPv6"},
			{short: 'L', long: "lport", help: "the local port column"},
			{short: 'U', long: "print-uid", help: "the UID column"},
			{short: 'u', long: "uid", arg: "UID", help: "only this UID's connects"},
			{short: 'c', long: "count", help: "connects per source, destination and port instead"},
			{short: 'd', long: "dns", help: "refused: DNS queries are not recorded"},
		}, bccMapOpts...),
		window: true,
		notes: append([]string{
			"BCC's tcpconnect as the recorded host's release prints it (0.18, Ubuntu 22.04: PID 6 wide and",
			"no -L, -4, -6; the same otherwise). One line per connection the recorded host opened in",
			"--since .. --until, from the TCP events (meta tcp \"events\"): each connect that sent a SYN,",
			"refused ones too, in every network namespace, at the time it sent it. COMM is the owner",
			"process's name (tcpconnect shows the calling thread's). An IPv4-mapped IPv6 connection is",
			"listed as IPv4, as tcpconnect does. Connections with no known process (kernel sockets) are",
			"left out (a header line counts them). -t counts from the first connect shown. -c: the",
			"counts tcpconnect prints at Ctrl-C (IPv4, then IPv6; most first, ties in the order seen).",
		}, bccScopeNote...),
		examples: []string{`clifr --since "02:00" --until "02:05" "tcpconnect -t -U"`,
			`clifr --since "02:00" --until "03:00" "tcpconnect -c -P 5432"`},
		prepare: func(p parsed, c *runCtx) (func() error, error) {
			const name = "tcpconnect"
			if err := bccCheck(name, p, c); err != nil {
				return nil, err
			}
			f, err := tcpFilterOpts(name, p)
			if err != nil {
				return nil, err
			}
			if v, ok := p.set["uid"]; ok {
				if f.UID, err = bccInt(name, "UID", v); err != nil {
					return nil, err
				}
			}
			o := query.TcpconnectOpts{Timestamp: p.has("timestamp"), PrintUID: p.has("print-uid"), LPort: p.has("lport"), Count: p.has("count")}
			return func() error {
				lines, err := tcpRun(c, name, p, true, f)
				if err != nil {
					return err
				}
				st := query.StyleAt(c.db, c.w.To)
				return c.emit(lines, func(i int) rowMeta { return rowMeta{TS: lines[i].TS, From: c.w.From, To: c.w.To} },
					func(w io.Writer) { query.PrintTcpconnect(w, lines, o, st.Bcc) })
			}, nil
		},
	}
}

func tcpacceptTool() *tool {
	return &tool{
		name:     "tcpaccept",
		synopsis: "[-T] [-t] [-p PID] [-P PORT[,...]] [-4|-6]",
		about:    "TCP accepts as BCC's tcpaccept prints them",
		opts: append([]opt{
			{short: 'T', long: "time", help: "the time (HH:MM:SS) in front of every line"},
			{short: 't', long: "timestamp", help: "seconds since the first accept shown"},
			{short: 'p', long: "pid", arg: "PID", help: "only this process's accepts"},
			{short: 'P', long: "port", arg: "PORT[,...]", help: "only accepts on these local ports"},
			{short: '4', long: "ipv4", help: "only IPv4"},
			{short: '6', long: "ipv6", help: "only IPv6"},
		}, bccMapOpts...),
		window: true,
		notes: append([]string{
			"BCC's tcpaccept (the same in BCC 0.18 to 0.36; 0.18 has no -4, -6). One line per",
			"connection a process accepted in --since .. --until, from the TCP events, in every network",
			"namespace. The time is when the connection was established: tcpaccept prints it when",
			"accept() returns, usually microseconds later (later when the application is slow to accept).",
			"Connections no process accepted are left out, as by tcpaccept. COMM is the process's name",
			"(tcpaccept shows the accepting thread's). -t counts from the first accept shown.",
		}, bccScopeNote...),
		examples: []string{`clifr --since "02:00" --until "02:05" "tcpaccept -T -P 443"`},
		prepare: func(p parsed, c *runCtx) (func() error, error) {
			const name = "tcpaccept"
			if err := bccCheck(name, p, c); err != nil {
				return nil, err
			}
			f, err := tcpFilterOpts(name, p)
			if err != nil {
				return nil, err
			}
			return func() error {
				lines, err := tcpRun(c, name, p, false, f)
				if err != nil {
					return err
				}
				return c.emit(lines, func(i int) rowMeta { return rowMeta{TS: lines[i].TS, From: c.w.From, To: c.w.To} },
					func(w io.Writer) { query.PrintTcpaccept(w, lines, p.has("time"), p.has("timestamp"), query.BccClock) })
			}, nil
		},
	}
}

func tcptracerTool() *tool {
	return &tool{
		name:     "tcptracer",
		synopsis: "[-t] [-v] [-p PID] [-N NETNS] [-4|-6]",
		about:    "TCP connects, accepts and closes as BCC's tcptracer prints them",
		opts: append([]opt{
			{short: 't', long: "timestamp", help: "time since the first event shown (seconds; nanoseconds with -v)"},
			{short: 'p', long: "pid", arg: "PID", help: "only this process's events"},
			{short: 'N', long: "netns", arg: "NETNS", help: "only this network namespace (its inode number)"},
			{short: '4', long: "ipv4", help: "only IPv4 sockets"},
			{short: '6', long: "ipv6", help: "only IPv6 sockets (IPv4-mapped ones included)"},
			{short: 'v', long: "verbose", help: "event names and the NETNS column"},
		}, bccMapOpts...),
		window: true,
		notes: append([]string{
			"BCC's tcptracer (the same in BCC 0.18 to 0.36; 0.18 has no -4, -6). Over --since ..",
			"--until, from the TCP events, in every network namespace: C when a connection the host",
			"opened became established, A when a process accepted one (at the time it was established:",
			"the accept time is not recorded), X when the application closed a connected socket, refused",
			"connects included (not one closed during its handshake). Lines are in time order (tcptracer",
			"prints them as its per-CPU buffers deliver them). PID and COMM are the socket's owner process",
			"(tcptracer shows the calling thread's; an X by another process holding the socket is shown",
			"as the owner's). As tcptracer, an IPv6 socket connecting to an IPv4-mapped address has a C",
			"only with -6. Connections with no known process are left out (a header line counts them).",
			"-t counts from the first event shown; -v -t prints milliseconds as nanoseconds.",
		}, bccScopeNote...),
		examples: []string{`clifr --since "02:00" --until "02:05" "tcptracer -t"`,
			`clifr --since "02:00" --until "03:00" "tcptracer -v -p 1234"`},
		prepare: func(p parsed, c *runCtx) (func() error, error) {
			const name = "tcptracer"
			if err := bccCheck(name, p, c); err != nil {
				return nil, err
			}
			f, err := tcpFilterOpts(name, p)
			if err != nil {
				return nil, err
			}
			o := query.TracerOpts{Timestamp: p.has("timestamp"), Verbose: p.has("verbose"), PID: f.PID, IP: f.IP}
			if v, ok := p.set["netns"]; ok {
				if o.NetNS, err = strconv.ParseUint(v, 10, 32); err != nil {
					return nil, fmt.Errorf("%s: bad NETNS %q", name, v)
				}
			}
			return func() error {
				hostNS := query.MetaAt(c.db, "netns_host", c.w.From)
				if hostNS == "" {
					hostNS = query.MetaAt(c.db, "netns_host", c.w.To)
				}
				host, _ := strconv.ParseUint(hostNS, 10, 32)
				lines, unknown, err := query.TracerEvents(c.db, c.w.From, c.w.To, host)
				if err != nil {
					return err
				}
				lines = query.FilterTracer(lines, o)
				if lines, err = keepScope(c, name, p, lines, func(l query.TracerLine) (int, int64) { return l.PID, l.TS }); err != nil {
					return err
				}
				c.header("%s: %d events, %s .. %s", name, len(lines), query.FormatMS(c.w.From), query.FormatMS(c.w.To))
				if host == 0 {
					c.header("%s: the host's network namespace is not recorded (before schema 15): its NETNS shows as 0", name)
				}
				if err := tcpNotes(c, name, unknown); err != nil {
					return err
				}
				return c.emit(lines, func(i int) rowMeta { return rowMeta{TS: lines[i].TS, From: c.w.From, To: c.w.To} },
					func(w io.Writer) { query.PrintTcptracer(w, lines, o) })
			}, nil
		},
	}
}

func tcpretransTool() *tool {
	return &tool{
		name:     "tcpretrans",
		synopsis: "[-l] [-c] [-s] [-4|-6]",
		about:    "TCP retransmits (and tail loss probes) as BCC's tcpretrans prints them",
		opts: []opt{
			{short: 'l', long: "lossprobe", help: "tail loss probes too (T: L)"},
			{short: 'c', long: "count", help: "retransmits per flow (what tcpretrans -c prints at Ctrl-C)"},
			{short: 's', long: "sequence", help: "the segment's sequence number"},
			{short: '4', long: "ipv4", help: "only IPv4 sockets"},
			{short: '6', long: "ipv6", help: "only IPv6 sockets (IPv4-mapped ones included)"},
		},
		window: true,
		notes: []string{
			"BCC's tcpretrans as the recorded host's release prints it (0.18, Ubuntu 22.04: PID 6 wide;",
			"-s, -4 and -6 are 0.25's, printed in its layout). One line per retransmit in --since ..",
			"--until (recorded since schema 18), in every network namespace, in time order (tcpretrans",
			"prints IPv4 and IPv6 events from two buffers): the time, the process running when it was",
			"sent (usually 0: a timer), the socket's family (an IPv6 socket talking to an IPv4 address is",
			"6, with ::ffff: addresses), its addresses, R (or L: a tail loss probe, with -l), the socket's",
			"state and with -s the segment's first sequence number (0 for a probe). clifrd records at most",
			"--event-budget-retransmits a second (1000; a header says when it shed some). -c: the count",
			"per flow, IPv4 then IPv6, each by count ascending (ties in the order of their first",
			"retransmit: tcpretrans's follow its hash table).",
		},
		examples: []string{`clifr --since "02:00" --until "02:05" "tcpretrans"`,
			`clifr --since "02:00" --until "03:00" "tcpretrans -c"`},
		prepare: func(p parsed, c *runCtx) (func() error, error) {
			const name = "tcpretrans"
			if err := bccCheck(name, p, c); err != nil {
				return nil, err
			}
			f, err := tcpFilterOpts(name, p)
			if err != nil {
				return nil, err
			}
			o := query.RetransOpts{Sequence: p.has("sequence"), Count: p.has("count")}
			return func() error {
				lines, err := query.Retransmits(c.db, c.w.From, c.w.To, p.has("lossprobe"))
				if err != nil {
					return err
				}
				lines = query.FilterRetrans(lines, f.IP)
				c.header("%s: %d events, %s .. %s", name, len(lines), query.FormatMS(c.w.From), query.FormatMS(c.w.To))
				schema := query.MetaAt(c.db, "schema_version", c.w.From)
				if schema == "" {
					schema = query.MetaAt(c.db, "schema_version", c.w.To)
				}
				if v, _ := strconv.Atoi(schema); v < 18 {
					c.header("%s: recorded before schema 18: retransmits were only counted per connection (ss -ti), not recorded one by one", name)
				}
				if query.MetaAt(c.db, "tcp", c.w.From) == "sample" {
					return fmt.Errorf("%s: recorded with --tcp sample: TCP was sampled, not traced", name)
				}
				if n := query.BudgetNote(c.db, c.w.From, c.w.To, "retransmits"); n != "" {
					c.header("%s", n)
				}
				if n := query.RetransLost(c.db, c.w.From, c.w.To); n > 0 {
					c.header("%s: incomplete: %d retransmit events lost (the kernel's buffer was full)", name, n)
				}
				st := query.StyleAt(c.db, c.w.To)
				return c.emit(lines, func(i int) rowMeta { return rowMeta{TS: lines[i].TS, From: c.w.From, To: c.w.To} },
					func(w io.Writer) { query.PrintTcpretrans(w, lines, o, st.Bcc, query.BccClock) })
			}, nil
		},
	}
}
