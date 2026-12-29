package main

import (
	"fmt"
	"os"
	"strings"
)

const mainHelp = `clifr shows what a Linux diagnostic command would have printed at a past
moment, using data recorded by clifrd. clifr never runs the command itself:
it rebuilds the output from the recording.

Usage:
  clifr --at TIME [OPTIONS] "COMMAND [ARGS]"
  clifr --since TIME [--until TIME] [OPTIONS] "COMMAND [ARGS]"
  clifr --now [OPTIONS] "COMMAND [ARGS]"
  clifr diff --at TIME_A --at TIME_B [OPTIONS] "COMMAND [ARGS]"
  clifr info [OPTIONS]
  clifr tui [--since TIME [--until TIME]]
  clifr help COMMAND

Supported commands:
  ps, top, atop, iotop, htop, nethogs, pstree, pidstat, sar, lsof, ss, netstat, vmstat, mpstat,
  iostat, free, uptime, df, mount, findmnt, date, hostname, uname, who, w, last, nstat,
  ip, dmesg, systemctl, systemd-cgls, swapon, lsmod, lsblk, lslocks, ipcs, lsipc, lscpu, lsmem, lsns,
  sysctl, slabtop, numastat, conntrack, nfsstat, mountstats, execsnoop, tcpconnect, tcpaccept,
  tcptracer, tcpretrans
  events, life, oom, mounts, containers, pstore (clifr only: timeline,
  process lifetimes, OOM kills, mount table, containers by their cgroups,
  kernel crash records)
  Run "clifr help COMMAND" to see which options are supported for recorded
  data. Unsupported options are rejected with an error.

Time:
  -a, --at TIME        a single moment
  -S, --since TIME     start of a range
  -U, --until TIME     end of a range (default: now)
      --now            the present: clifrd takes a sample and writes it to disk
                       at once, and the command shows it (at most one every
                       10 s; an older one's age is printed). With --since:
                       a range that ends now. On the recorded host itself, as
                       root or a member of the clifr group
  -T, --tz ZONE        time zone for TIME values and output (default: local time)

  TIME accepts "YYYY-MM-DD HH:MM:SS", "YYYY-MM-DD HH:MM", "YYYY-MM-DD",
  "HH:MM" (today), relative times ("2 hours ago", "-30m") and "yesterday",
  "today", "now". The resolved time and time zone are printed on stderr.

Range views (with --since):
  A range has no single moment, so clifr summarizes it by default.
      --summary        one report for the range; for ps and lsof one row per
                       object with first/last seen and peaks; for ss and
                       netstat one row per process (default)
      --list           ss, netstat: every TCP connection of the range, one row
                       each, with its open and close times
      --changes        ps, ss, netstat, lsof, df, mount: only what appeared,
                       disappeared or changed between consecutive samples
      --samples        full command output for every sample
  -e, --every DUR      spacing between samples for --samples
                       (rounded up to a multiple of the recording interval)
  -n, --number N       stop after N samples

Output:
  -j, --json           JSON Lines: one object per row, with its times (ts_ms,
                       sample_ts_ms, from_ms, to_ms) and "sampled", the
                       fields whose values come from a sample (others exact)
  -I, --interactive    page through samples (default when output is a terminal)
      --plain          never page, just print (default when output is piped)

Interactive keys:
  PgDn / n    next sample          PgUp / p    previous sample
  Home        first sample         End         last sample
  g           jump to a time       q           quit
  arrows, space, b: scroll within a sample
  (at g, HH:MM is on the day of the sample shown)

Sources:
  -D, --data-dir DIR   local recording directory (default /var/lib/clifr), or a
                       bundle (clifrd bundle -o FILE); once per part of a
                       split bundle (clifrd bundle --split)
      --salvage        read a damaged bundle (a transfer cut short, a changed
                       file): its files with good checksums, a warning for each
                       one left out; without it a damaged bundle is refused
  -H, --host HOST      another host's recording, from its clifrd --serve
                       (HOST, HOST:PORT or https://HOST:PORT; port 8443): the
                       files the query needs are fetched (cached in
                       ~/.cache/clifr) and the query runs here
      --token TOKEN    access token for --host (or CLIFR_TOKEN; on the
                       server: clifrd token new)
      --tls-fingerprint SHA256:...  the certificate --host must have, to pin
                       it on first use without a terminal (clifrd logs it);
                       pins are kept in ~/.config/clifr/known_hosts
      --tls-ca FILE    accept only a --host certificate signed by this CA
                       (or CLIFR_TLS_CA; clifrd --serve-tls-config); without
                       it the system's CAs are trusted, else clifr pins
      --style STYLE    print free, top, df and lsof as these tools' versions do:
                       rhel-8, rhel-9, rhel-10, ubuntu-22.04, ubuntu-24.04,
                       debian-13, opensuse-leap-16, opensuse-tumbleweed or
                       current (default: the recorded host's distribution;
                       current if unknown)

Other:
  -v, --version        show version
  -h, --help           show this help

Other commands:
  clifr verify         compare real tool output saved by clifrd --verify-every
                       with the reconstruction
  clifr verify --integrity
                       check every data file: against the SHA-256 clifrd
                       logged when it wrote it, else by reading every page
                       (checksums, structure); lists damaged files, exit 1.
                       With -D FILE.tar: a bundle's summary (window, samples,
                       gaps, crashes) and every file against bundle.json
  clifr verify --integrity --seal-key @FILE [--seal-anchor ANCHOR]
                       also check the seals (clifrd seal-setup): every seal
                       with the verification key (@FILE, or the key itself,
                       which every user sees in ps meanwhile; repeat for
                       older chains), every data file against its sealed line,
                       every removal; an ANCHOR (KEYID/EPOCH:TAG, clifrd's
                       hourly "seal anchor" log line kept elsewhere) must still
                       be reached. Exit 1 when anything was altered
  clifr export TABLE   one recorded table as CSV; a text cell starting with
                       = + - @ gets a ' (a spreadsheet would run it as a
                       formula); --csv-raw writes the cells as recorded
  clifr tui            browse a window in the terminal (default: the last
                       hour): CPU, memory, load, I/O pressure, processes
                       and forks per second over time,
                       with OOM kills, boots, logins, failed or restarting
                       units, memory balloon changes and gaps marked; a cursor moved sample by sample
                       (arrows; shift: a timeline column; g: go to a time;
                       n/N: the next event; space: play; z/Z: zoom in, out) and a pane with top, ps, ss, lsof, events, oom
                       and 13 other commands at the cursor (tab, 1-9 0; /
                       keeps the lines a regular expression matches, any
                       case); m marks A and B, d compares them as clifr diff;
                       ? lists the keys. Without --until the window follows
                       the clock ("live"): what clifrd writes (every flush
                       interval, 5 minutes by default) is read as it comes,
                       also with --host; not from a bundle

Environment variables:
  CLIFR_AT, CLIFR_SINCE, CLIFR_UNTIL, CLIFR_TZ, CLIFR_DATA_DIR, CLIFR_STYLE,
  CLIFR_HOST, CLIFR_TOKEN, CLIFR_TLS_FINGERPRINT, CLIFR_LIVE_SOCKET (the
  socket of --now and events --follow, if not /run/clifr/live.sock)
  (--at on the command line ignores CLIFR_SINCE and CLIFR_UNTIL; --since
  or --until ignores CLIFR_AT; --now ignores all three)

Examples:
  # Processes at 02:45 this morning
  clifr --at "02:45" "ps aux"

  # Open connections at this moment, also kept in the recording
  clifr --now "ss -tnp"

  # What happens from now on, as it happens
  clifr events --follow

  # Every process whose name matches cron yesterday, one row each
  clifr --since yesterday --until today "ps aux" | grep cron

  # Who talked to the database between 02:00 and 03:00
  clifr --since "2026-10-02 02:00" --until "2026-10-02 03:00" \
        "ss -tanp dst 10.0.4.21 and dport = :5432"

  # Compare listening ports before and after a deployment
  clifr diff --at "14:00" --at "14:20" "ss -ltnp"

  # Disk activity every minute between 02:00 and 02:30
  clifr --since "02:00" --until "02:30" --samples -e 1m "iostat -x"

  # What happened in the last hour: starts, exits, OOM kills, mounts, gaps
  clifr --since "1 hour ago" events

  # What the recording covers
  clifr info
`

// diffHelp is "clifr help diff". diffCommands is every tool with diff: true
// (TestDiffHelp keeps them in step).
const diffCommands = "ps, ss, netstat, lsof, df, mount, findmnt"

const diffHelp = `diff: what changed between two moments

Usage:
  clifr diff --at A --at B [OPTIONS] "COMMAND [ARGS]"

COMMAND is one of ` + diffCommands + `, with any of its options.
clifr rebuilds its output at A and at B (B must be later) and prints three
tables in the command's own format:
  appeared   rows at B that were not there at A
  gone       rows at A that are not there at B
  changed    rows at both whose identity is the same but that changed (as at B)

What a row is, and what counts as changed (values that move at every sample,
such as CPU, memory or queue sizes, never do):
  ps         a process (PID and start time: a reused PID is a new process);
             changed: command line, user, parent or terminal
  ss, netstat  a socket; changed: state or owning process
  lsof       a process's fd; changed: it refers to another file
  df         a mount; changed: device or Use%
  mount      a mount; changed: type or options (e.g. remounted read-only)
  findmnt    a mount; changed: source or options

Both moments must be in the recording: the last few minutes are not on disk
yet (flush interval; clifr --now writes them). For every change between consecutive samples over a
range, use --since A --until B "COMMAND" --changes. With --json each row has
"change" ("+", "-" or "~"), ts_ms (B) and from_ms (A).

Examples:
  clifr diff --at "14:00" --at "14:20" "ss -ltnp"
  clifr diff --at "1 hour ago" --at "10 minutes ago" "ps -u postgres -o pid,etime,args"
  clifr diff --at yesterday --at today "df -h"
  clifr diff --at "08:00" --at "12:00" "lsof -p 1234"
`

func helpTool(name string) error {
	if name == "diff" {
		fmt.Print(diffHelp)
		return nil
	}
	if subcommands[name] { // info, verify, export, tui...: described in the main help
		fmt.Print(mainHelp)
		return nil
	}
	t, ok := tools[name]
	if !ok {
		if why := later[name]; why != "" {
			return fmt.Errorf("%s: %s", name, why)
		}
		return usageError{fmt.Errorf("%q is not a supported command (see: clifr help)", name)}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s\n\nUsage:\n  clifr --at TIME \"%s", t.name, t.about, t.name)
	if t.synopsis != "" {
		fmt.Fprintf(&b, " %s", t.synopsis)
	}
	fmt.Fprintf(&b, "\"\n  clifr --since TIME [--until TIME] \"%s ...\"\n", t.name)
	if len(t.opts) > 0 {
		b.WriteString("\nSupported options (any other is rejected):\n")
		for _, o := range t.opts {
			var names []string
			if o.short != 0 {
				names = append(names, "-"+string(o.short))
			}
			if o.long != "" {
				names = append(names, "--"+o.long)
			}
			n := strings.Join(names, ", ")
			switch {
			case o.optional:
				n += "[=" + o.arg + "]"
			case o.arg != "":
				n += " " + o.arg
			}
			fmt.Fprintf(&b, "  %-22s %s\n", n, o.help)
		}
	}
	if len(t.notes) > 0 {
		b.WriteString("\nNotes:\n")
		for _, n := range t.notes {
			fmt.Fprintf(&b, "  %s\n", n)
		}
	}
	if len(t.examples) > 0 {
		b.WriteString("\nExamples:\n")
		for _, e := range t.examples {
			fmt.Fprintf(&b, "  %s\n", e)
		}
	}
	_, err := os.Stdout.WriteString(b.String())
	return err
}
