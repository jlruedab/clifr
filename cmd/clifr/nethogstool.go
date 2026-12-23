package main

import (
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"

	"clifr/internal/query"
)

func nethogsTool() *tool {
	return &tool{
		name: "nethogs", synopsis: "[-t] [-v MODE] [-s] [-l] [-b] [-a] [-d SEC] [-c COUNT] [-P PID]... [DEVICE...]",
		opts: []opt{
			{short: 't', help: "trace mode: each refresh as \"Refreshing:\" and program/PID/UID<TAB>sent<TAB>received lines"},
			{short: 'v', arg: "MODE", help: "0 kB/s (the default), 1 total kB, 2 total bytes, 3 total MB, 4 MB/s, 5 GB/s (0.8.5: 0 to 3)"},
			{short: 's', help: "sort by sent (the default: received)"},
			{short: 'l', help: "the command line after the program (0.8.6 and later)"},
			{short: 'b', help: "the program's base name only (nethogs 0.8.7 and later)"},
			{short: 'a', help: "every device, loopback too"},
			{short: 'd', arg: "SEC", help: "seconds between refreshes (snapped to the process samples)"},
			{short: 'c', arg: "COUNT", help: "COUNT refreshes (the first is nethogs's first: nothing counted yet)"},
			{short: 'P', arg: "PID", help: "only this process (more than once: these); the others' traffic is in unknown TCP (0.8.6 and later)"},
			{short: 'C', help: "TCP and UDP (refused: clifr records TCP only)"},
		},
		about:  "processes' network traffic as nethogs shows it (TCP)",
		window: true,
		notes: []string{
			"nethogs's screen as text (without a screen height: every process; $COLUMNS, else the terminal's,",
			"else 80 wide) or, with -t, its trace output, as the recorded host's release prints them (0.8.8; 0.8.5",
			"to 0.8.7: units KB/sec, KB, B and the DEV column 5 wide; 0.8.5: long names cut at both ends, totals",
			"in 32 bits). Recorded since schema 21 (clifrd",
			"--tcp-traffic, on by default): the kernel's counters of each TCP connection (payload bytes and",
			"segments, pure ACKs and retransmits included), read at every process sample and at each close, put",
			"on the connection's owner (as ss -p) and on the device the kernel routes it through. nethogs counts",
			"packets as libpcap captures them: clifr adds each segment's headers (Ethernet 14 bytes where the",
			"device has it, IPv4 20 or IPv6 40, TCP 32 with timestamps); bulk sends through TSO count a few",
			"percent high. UDP, forwarded traffic and other network namespaces are not recorded. A connection",
			"whose owner is not known (no process held it at a sample) is in unknown TCP, as nethogs does; short",
			"connections that nethogs misses (gone before it finds their process) are on their process. nethogs",
			"counts a process's traffic on every device it captures; clifr counts each connection once, on its",
			"device. The default devices: all but loopback (nethogs: those up and running, not loopback).",
			"At --at T: one refresh, the interval between the two process samples at or before T. Over a range:",
			"nethogs's first refresh at the first process sample, then one per -d SEC (default: every process",
			"sample), at most -c COUNT in all. Rates are over each interval (nethogs: the last 5 s); totals",
			"(-v 1, 2, 3) count from the first refresh. In the rate modes a process stays listed until its",
			"connections were idle 50 s (CONNTIMEOUT), as nethogs drops them. Lines with equal values keep",
			"nethogs's order (the newest process first). Not printed: -t's \"Unknown connection:\" lines.",
		},
		examples: []string{`clifr --at "02:45" "nethogs -t"`, `clifr --since "02:40" --until "02:50" "nethogs -v 2 -d 60"`,
			`clifr --since "02:40" --until "02:50" "nethogs -t -P 4242 eth0"`},
		prepare: func(p parsed, c *runCtx) (func() error, error) {
			if p.has("C") {
				return nil, errors.New("nethogs: -C: UDP traffic is not recorded (TCP only)")
			}
			o := query.NethogsOpts{Trace: p.has("t"), SortSent: p.has("s"), Cmdline: p.has("l"), Basename: p.has("b"),
				All: p.has("a"), Devices: p.pos}
			if p.has("v") {
				// nethogs: atoi(optarg) % VIEWMODE_COUNT.
				n, err := strconv.Atoi(p.set["v"])
				if err != nil || n < 0 {
					return nil, fmt.Errorf("nethogs: bad view mode %q (0 to 5)", p.set["v"])
				}
				o.Mode = n
			}
			for _, v := range p.all["P"] {
				n, err := strconv.Atoi(v)
				if err != nil || n < 1 {
					return nil, fmt.Errorf("nethogs: bad PID %q", v)
				}
				o.PIDs = append(o.PIDs, n)
			}
			var stepMS int64
			if p.has("d") {
				d, err := strconv.ParseFloat(p.set["d"], 64)
				if err != nil || d <= 0 || math.IsInf(d, 0) {
					return nil, fmt.Errorf("nethogs: bad delay %q (seconds)", p.set["d"])
				}
				stepMS = int64(d * 1000)
			}
			count := 0
			if p.has("c") {
				n, err := strconv.Atoi(p.set["c"])
				if err != nil || n < 1 {
					return nil, fmt.Errorf("nethogs: bad number of updates %q", p.set["c"])
				}
				count = n
			}
			if !c.w.IsRange() && (p.has("d") || p.has("c")) {
				return nil, errors.New("nethogs: with --at, one refresh (the interval between the two process samples at or before it); for -d and -c use --since and --until")
			}
			return func() error {
				ts, err := query.ScreenTimes(c.db, c.w, stepMS, count, "nethogs")
				if err != nil {
					return err
				}
				end := ts[len(ts)-1]
				switch query.NethogsTraffic(c.db, end) {
				case "":
					return errors.New("nethogs: per-process traffic is not in this recording (recorded since schema 21, clifrd 0.6.0)")
				case "off":
					return errors.New("nethogs: recorded without per-process traffic (clifrd --tcp-traffic=false)")
				case "close":
					c.header("nethogs: open connections are counted only at their close (sock_diag was not available)")
				}
				st := query.StyleAt(c.db, end)
				o.Release = query.NethogsRelease(st)
				lacks := func(opt string) error {
					return fmt.Errorf("nethogs: %s: not in nethogs %s (the recorded host's release)", opt, query.NethogsVersion(st))
				}
				switch {
				case o.Release == 85 && o.Cmdline:
					return lacks("-l")
				case o.Release == 85 && len(o.PIDs) > 0:
					return lacks("-P")
				case o.Release == 85 && o.Basename:
					return lacks("-b (0.8.5's -b is its bug-hunt mode)")
				case o.Release == 86 && o.Basename:
					return lacks("-b")
				}
				if o.Release == 85 {
					o.Mode %= 4 // VIEWMODE_COUNT
				} else {
					o.Mode %= 6
				}
				if err := nethogsDevices(c, o, end); err != nil {
					return err
				}
				if _, err := query.LoadUsers(c.db, end); err != nil {
					return err
				}
				screens, err := query.Nethogs(c.db, ts, o)
				if err != nil {
					return err
				}
				if !c.w.IsRange() {
					screens = screens[1:]
					c.header("nethogs: the interval between the process samples of %s and %s (%.0f s)",
						query.FormatMS(ts[0]), query.FormatMS(ts[1]), float64(ts[1]-ts[0])/1000)
				} else {
					c.header("nethogs: %d refreshes, %s .. %s: nethogs's first (nothing counted yet), then the intervals between process samples",
						len(screens), query.FormatMS(ts[0]), query.FormatMS(end))
				}
				c.header("nethogs: TCP in the host's network namespace only; packet sizes estimated (payload + headers per segment)")
				if n, gap := query.NethogsUnread(c.db, ts); n > 0 {
					c.header("nethogs: %d of %d interval bounds without a read of the open connections' counters (clifrd reads them %.0f s apart here: reads are spaced out where they are slow, as with many connections): their traffic shows in the interval of the next read or of their close",
						n, len(ts), float64(gap)/1000)
				}
				if o.Mode == 0 || o.Mode == 4 || o.Mode == 5 {
					c.header("nethogs: rates over each interval (nethogs: over its last 5 s)")
				}
				width := htopWidth()
				shown := query.NethogsShown(screens, o, st)
				return c.emit(shown, func(i int) rowMeta { return rowMeta{TS: shown[i].TS, From: shown[i].From, To: shown[i].TS} },
					func(w io.Writer) { query.PrintNethogs(w, screens, o, st, width) })
			}, nil
		},
	}
}

// nethogsDevices refuses, as nethogs does, a list of devices of which none
// can be watched: the names the recording does not know, and loopback
// without -a.
func nethogsDevices(c *runCtx, o query.NethogsOpts, t int64) error {
	if len(o.Devices) == 0 {
		return nil
	}
	links, _, err := query.LinksAt(c.db, t)
	if err != nil {
		return err
	}
	var known []string
	for _, l := range links {
		if !l.Gone {
			known = append(known, l.Name)
		}
	}
	for _, d := range o.Devices {
		if slices.Contains(known, d) && (o.All || d != "lo") {
			return nil
		}
	}
	return fmt.Errorf("nethogs: No devices to monitor. Use '-a' to allow monitoring loopback interfaces or devices that are not up/running (recorded devices: %s)",
		strings.Join(known, " "))
}
