package query

import (
	"database/sql"
	"fmt"
	"io"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"clifr/internal/live"
	"clifr/internal/store"
)

// Event is one line of the clifr events timeline.
type Event struct {
	TS    int64  `json:"ts_ms"`
	Kind  string `json:"kind"` // one of EventKinds; followed events also lost
	Exact bool   `json:"exact"`
	PID   int    `json:"pid,omitempty"`
	// Detail: the whole event as one text (the table's columns together).
	Detail string `json:"detail"`
	// The table's columns, for process events (start, exit, oom): PPID, the
	// user, STATUS (an exit's code, signal name or "OOM"; an OOM kill's RSS),
	// LIFE (exit: how long it ran; at least that when the exit is bounded by
	// samples), SENT BY (who sent the fatal signal) and the command line.
	PPID     int    `json:"ppid,omitempty"`
	User     string `json:"user,omitempty"`
	Status   string `json:"status,omitempty"`
	ExitCode *int64 `json:"exit_code,omitempty"`
	Signal   string `json:"signal,omitempty"`
	LifeMS   *int64 `json:"life_ms,omitempty"`
	SentBy   string `json:"sent_by,omitempty"`
	Command  string `json:"command,omitempty"`
}

// killerCmdMax: runes of a signal sender's command line in an exit's
// detail (--json has it whole, in life).
const killerCmdMax = 60

// EventKinds are the kinds Events can return, in the order help lists them;
// tcp only when asked for.
var EventKinds = []string{"start", "exit", "oom", "mount", "unmount", "remount", "unit", "gap", "skipped", "guard", "tcp"}

// Events merges what happened in [from, to]: process starts and exits
// (exact from events, else bounded by samples), OOM kills, mount changes,
// systemd units' changes of state, recorder gaps and skipped samples,
// guard-rail events and TCP connections. re filters the process events and
// connections by command line; kinds selects kinds (nil: all but tcp).
func Events(db *store.DB, from, to int64, re *regexp.Regexp, kinds map[string]bool) ([]Event, error) {
	want := func(k string) bool { return kinds == nil && k != "tcp" || kinds[k] }
	var out []Event
	if want("start") || want("exit") {
		rows, err := Life(db, from, to, re)
		if err != nil {
			return nil, err
		}
		sampled, err := sampledAfter(db, from, to)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if want("start") && r.Start >= from && r.Start <= to {
				out = append(out, startEvent(r))
			}
			// Without an exit event, a process that was not seen again is an
			// exit only if the recorder took another sample; otherwise the
			// recorder stopped.
			if want("exit") && (r.EndKind == "exact" || r.EndKind == "after" && sampled(r.End)) && r.End >= from && r.End <= to {
				out = append(out, exitEvent(r))
			}
		}
	}
	if want("oom") {
		kills, err := OOMKills(db, from, to, 0)
		if err != nil {
			return nil, err
		}
		for _, k := range kills {
			if re == nil || re.MatchString(k.Command) {
				out = append(out, oomEvent(k))
			}
		}
	}
	if want("mount") || want("unmount") || want("remount") {
		ms, err := MountChanges(db, from, to)
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			if want(m.Action) {
				out = append(out, Event{TS: m.TS, Kind: m.Action, Exact: true,
					Detail: live.MountText(m.Point, m.FSType, m.Source, m.Options)})
			}
		}
	}
	if want("unit") {
		ev, err := unitEvents(db, from, to)
		if err != nil {
			return nil, err
		}
		out = append(out, ev...)
	}
	if want("tcp") {
		ev, err := tcpEvents(db, from, to, re)
		if err != nil {
			return nil, err
		}
		out = append(out, ev...)
	}
	if want("gap") || want("skipped") {
		ev, err := recorderGaps(db, from, to, want("gap"), want("skipped"))
		if err != nil {
			return nil, err
		}
		out = append(out, ev...)
	}
	if want("guard") {
		rows, err := db.Query(`SELECT ts, kind, COALESCE(detail, '') FROM guard_events WHERE ts BETWEEN ? AND ? ORDER BY ts`, from, to)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var e Event
			var kind, detail string
			if err := rows.Scan(&e.TS, &kind, &detail); err != nil {
				rows.Close()
				return nil, err
			}
			e.Kind, e.Exact, e.Detail = "guard", true, kind+": "+detail
			out = append(out, e)
		}
		rows.Close()
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].TS < out[j].TS })
	return out, nil
}

// userOf names a recorded user ("" when unknown).
func userOf(uid *int64) string {
	if uid == nil {
		return ""
	}
	return UserName(int(*uid), false)
}

func startEvent(r LifeRow) Event {
	return Event{TS: r.Start, Kind: "start", Exact: true, PID: r.PID,
		Detail: fmt.Sprintf("ppid %d: %s", r.PPID, r.Command),
		PPID:   r.PPID, User: userOf(r.UID), Command: r.Command}
}

func exitEvent(r LifeRow) Event {
	exit := r.Exit()
	if by := r.SentBy(); by != "" {
		exit += " from " + by
		if c := []rune(r.KillerCommand); len(c) > killerCmdMax {
			exit += " [" + string(c[:killerCmdMax]) + "...]"
		} else if len(c) > 0 {
			exit += " [" + r.KillerCommand + "]"
		}
	}
	d := fmt.Sprintf("%s after %s: %s", exit, fmtDur(r.Duration), r.Command)
	if r.EndKind == "after" {
		d = "between this sample and the next, " + d
	}
	e := Event{TS: r.End, Kind: "exit", Exact: r.EndKind == "exact", PID: r.PID, Detail: d,
		PPID: r.PPID, User: userOf(r.UID), Status: r.Exit(), ExitCode: r.ExitCode, SentBy: r.SentBy(), Command: r.Command}
	if r.Signal != nil {
		e.Signal = r.Exit()
		if r.OOMKilled {
			e.Signal = "SIGKILL"
		}
	}
	life := r.Duration
	e.LifeMS = &life
	return e
}

func oomEvent(k OOMKill) Event {
	return Event{TS: k.TS, Kind: "oom", Exact: true, PID: k.PID,
		Detail: fmt.Sprintf("RSS %d kB: %s", k.RSSKB, k.Command),
		Status: "RSS " + shortKB(k.RSSKB), Command: k.Command, PPID: k.PPID, User: k.User}
}

// unitEvents: the changes of state of systemd's units (not of their jobs or
// descriptions alone), units loaded and no longer loaded. The state before
// comes from the snapshot and the changes before the range.
func unitEvents(db *store.DB, from, to int64) ([]Event, error) {
	rows, err := db.Query(`SELECT ts, action, name, load, active, sub FROM units WHERE ts <= ?
		ORDER BY ts, action = 'present' DESC, seq`, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	state := map[string]string{}
	var snap int64 = -1
	for rows.Next() {
		var ts int64
		var action, name, load, active, sub string
		if err := rows.Scan(&ts, &action, &name, &load, &active, &sub); err != nil {
			return nil, err
		}
		now := live.UnitState(load, active, sub)
		if action == "present" { // a snapshot replaces the table
			if ts != snap {
				clear(state)
				snap = ts
			}
			state[name] = now
			continue
		}
		was := state[name]
		if action == "gone" {
			now = live.UnitGone
			delete(state, name)
		} else {
			state[name] = now
		}
		if ts >= from && now != was {
			out = append(out, Event{TS: ts, Kind: "unit", Exact: true, Detail: live.UnitText(name, now, was)})
		}
	}
	return out, rows.Err()
}

// tcpEvents: the connections opened (and listening sockets) and closed in
// the range, from eBPF events: one only seen in a keyframe has no opening.
func tcpEvents(db *store.DB, from, to int64, re *regexp.Regexp) ([]Event, error) {
	rows, err := db.Query(`
		SELECT c.open_ts, c.close_ts, c.source, c.direction, c.laddr, c.lport, c.raddr, c.rport, COALESCE(c.netns, 0),
		       c.final_state = 2, c.pid, COALESCE(p.ppid, 0), p.uid, COALESCE(p.comm, ''), COALESCE(p.cmdline, '')
		FROM tcp_conns c
		LEFT JOIN `+procByKey+` p ON p.pid = c.pid AND p.start_time = c.start_time
		WHERE c.laddr != '' AND (c.open_ts BETWEEN ?1 AND ?2 OR c.close_ts BETWEEN ?1 AND ?2)
		ORDER BY c.open_ts, c.id`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var open int64
		var closed, uid sql.NullInt64
		var source, la, ra, comm, cmdline string
		var lport, rport, pid, ppid int
		var t live.TCP
		var failed sql.NullBool
		if err := rows.Scan(&open, &closed, &source, &t.Dir, &la, &lport, &ra, &rport, &t.NetNS, &failed, &pid, &ppid, &uid, &comm, &cmdline); err != nil {
			return nil, err
		}
		t.Local, t.Peer = net.JoinHostPort(la, strconv.Itoa(lport)), net.JoinHostPort(ra, strconv.Itoa(rport))
		var user *int64
		if uid.Valid && uid.Int64 >= 0 {
			user = &uid.Int64
		}
		cmd := ""
		if comm != "" || cmdline != "" {
			cmd = commandOf(cmdline, comm, "")
		}
		if re != nil && !re.MatchString(cmd) {
			continue
		}
		if source == "ebpf" && t.Dir != "" && t.Dir != "unknown" && open >= from && open <= to {
			t.Open, t.Closed = true, false
			out = append(out, tcpEvent(t, open, 0, pid, ppid, user, cmd))
		}
		if source != "ebpf" && closed.Valid && closed.Int64 <= open {
			continue // first seen by a keyframe as a time-wait socket: when it closed is not known
		}
		if closed.Valid && closed.Int64 >= from && closed.Int64 <= to {
			t.Open, t.Closed, t.NeverSetUp = false, true, failed.Bool
			out = append(out, tcpEvent(t, closed.Int64, open, pid, ppid, user, cmd))
		}
	}
	return out, rows.Err()
}

func tcpEvent(t live.TCP, ts, open int64, pid, ppid int, uid *int64, cmd string) Event {
	e := Event{TS: ts, Kind: "tcp", Exact: true, PID: pid, PPID: ppid, User: userOf(uid), Command: cmd}
	e.Detail, e.Status = t.Text()
	if t.Closed {
		life := max(ts-open, 0)
		e.LifeMS = &life
	}
	return e
}

// LiveEvent is an event from a running clifrd as Events returns it from the
// recording.
func LiveEvent(l live.Event) Event {
	uid := func(u *int) *int64 {
		if u == nil || *u < 0 {
			return nil
		}
		v := int64(*u)
		return &v
	}
	num := func(n *int) *int64 {
		if n == nil {
			return nil
		}
		v := int64(*n)
		return &v
	}
	cmd := ""
	if l.Comm != "" || l.Cmdline != "" {
		cmd = commandOf(l.Cmdline, l.Comm, "")
	}
	switch l.Kind {
	case "start", "exit":
		r := LifeRow{Start: l.TS, PID: l.PID, PPID: l.PPID, Command: cmd, UID: uid(l.UID)}
		if l.Kind == "start" {
			return startEvent(r)
		}
		r.Start, r.End, r.EndKind = l.StartMS, l.TS, "after"
		if l.Exact {
			r.EndKind = "exact"
		}
		r.Duration = max(r.End-r.Start, 0)
		r.ExitCode, r.Signal, r.OOMKilled = num(l.Code), num(l.Signal), l.OOM
		if k := l.Killer; k != nil {
			r.KillerPID, r.KillerUID, r.KillerComm = num(&k.PID), num(&k.UID), k.Comm
			if k.Cmdline != "" && k.PID != 0 && k.PID != l.PID {
				r.KillerCommand = commandOf(k.Cmdline, k.Comm, "")
			}
		}
		return exitEvent(r)
	case "oom":
		return oomEvent(OOMKill{TS: l.TS, PID: l.PID, Command: cmd, RSSKB: l.RSSKB, PPID: l.PPID, User: userOf(uid(l.UID))})
	case live.KindLost:
		return Event{TS: l.TS, Kind: "lost", Exact: true,
			Detail: fmt.Sprintf("%d events before this were not shown: they came faster than they were read (they are in the recording)", l.N)}
	}
	e := Event{TS: l.TS, Kind: l.Kind, Exact: l.Exact, PID: l.PID, PPID: l.PPID, User: userOf(uid(l.UID)),
		Command: cmd, Detail: l.Detail, Status: l.Status}
	if l.Kind == "tcp" && l.StartMS != 0 {
		life := max(l.TS-l.StartMS, 0)
		e.LifeMS = &life
	}
	return e
}

// RecordingStart is the time of the first sample (0 if there is none).
func RecordingStart(db *store.DB) int64 {
	var ts sql.NullInt64
	db.QueryRow(`SELECT MIN(ts) FROM samples`).Scan(&ts)
	return ts.Int64
}

// sampledAfter reports for a time t in [from, to] whether the recorder took
// a sample within 2.5 intervals after it.
func sampledAfter(db *store.DB, from, to int64) (func(t int64) bool, error) {
	iv := IntervalMS(db)
	if iv <= 0 {
		iv = 30_000
	}
	rows, err := db.Query(`SELECT ts FROM samples WHERE ts > ? AND ts <= ? ORDER BY ts`, from, to+3*iv)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ts []int64
	for rows.Next() {
		var t int64
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		ts = append(ts, t)
	}
	return func(t int64) bool {
		i := sort.Search(len(ts), func(i int) bool { return ts[i] > t })
		return i < len(ts) && ts[i]-t <= iv*5/2
	}, rows.Err()
}

// SampleTimes lists the samples in [from, to] at least every apart (all
// when every is 0), skipped ones left out.
func SampleTimes(db *store.DB, from, to, every int64) ([]int64, error) {
	rows, err := db.Query(`SELECT ts FROM samples WHERE skipped = 0 AND ts >= ? AND ts <= ? ORDER BY ts`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var ts int64
		if err := rows.Scan(&ts); err != nil {
			return nil, err
		}
		if len(out) == 0 || ts-out[len(out)-1] >= every {
			out = append(out, ts)
		}
	}
	return out, rows.Err()
}

// recorderGaps: time without samples (more than 2.5 intervals between two
// samples: the recorder was stopped or stalled) and skipped samples.
func recorderGaps(db *store.DB, from, to int64, gaps, skipped bool) ([]Event, error) {
	iv := IntervalMS(db)
	if iv <= 0 {
		iv = 30_000
	}
	rows, err := db.Query(`SELECT ts, skipped FROM samples WHERE ts BETWEEN ? AND ? ORDER BY ts`, from-3*iv, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	var prev int64
	for rows.Next() {
		var ts int64
		var skip int
		if err := rows.Scan(&ts, &skip); err != nil {
			return nil, err
		}
		if gaps && prev != 0 && ts-prev > iv*5/2 && ts >= from {
			out = append(out, Event{TS: prev, Kind: "gap", Exact: true,
				Detail: fmt.Sprintf("no samples for %s, until %s", fmtDur(ts-prev), FormatMS(ts))})
		}
		if skipped && skip != 0 && ts >= from {
			out = append(out, Event{TS: ts, Kind: "skipped", Exact: true, Detail: live.SkippedText})
		}
		prev = ts
	}
	return out, rows.Err()
}

// SignalFilter is events' --signal: exits ended by a signal; spec ("" =
// any) lists signals by name (KILL, SIGKILL, kill) or number.
func SignalFilter(spec string) (func(Event) bool, error) {
	want := map[string]bool{}
	for _, s := range strings.Split(spec, ",") {
		s = strings.ToUpper(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		var sig syscall.Signal
		if n, err := strconv.Atoi(s); err == nil && n > 0 && n < 65 {
			sig = syscall.Signal(n)
		} else if sig = unix.SignalNum("SIG" + strings.TrimPrefix(s, "SIG")); sig == 0 {
			return nil, fmt.Errorf("unknown signal %q", s)
		}
		want[signalName(sig)] = true
	}
	return func(e Event) bool {
		return e.Kind == "exit" && e.Signal != "" && (len(want) == 0 || want[e.Signal])
	}, nil
}

// signalName: as an exit's STATUS names it (LifeRow.Exit).
func signalName(s syscall.Signal) string {
	if n := unix.SignalName(s); n != "" {
		return n
	}
	return fmt.Sprintf("signal %d", int(s))
}

// PrintEvents prints the timeline as a table; "~" marks times bounded by
// samples, ">" a lifetime known to be at least that. SENT BY is as wide as
// its widest value, and left out when no event has a sender.
func PrintEvents(w io.Writer, evs []Event) {
	by := 0
	for _, e := range evs {
		by = max(by, len([]rune(e.SentBy)))
	}
	if by > 0 {
		by = max(by, len("SENT BY"))
	}
	PrintEventsWidth(w, evs, by)
}

// EventsHeader is the table's header with a SENT BY column of width by (0:
// none).
func EventsHeader(by int) string {
	return eventsLine("TIME", "EVENT", "PID", "PPID", "USER", "STATUS", "LIFE", "SENT BY", "COMMAND / DETAIL", by)
}

// PrintEventsWidth prints the table with a fixed SENT BY width (0: no such
// column; a longer value is cut): the tui prints one event at a time.
func PrintEventsWidth(w io.Writer, evs []Event, by int) {
	fmt.Fprintln(w, EventsHeader(by))
	PrintEventLines(w, evs, by)
}

// PrintEventLines is PrintEventsWidth without the header.
func PrintEventLines(w io.Writer, evs []Event, by int) {
	for _, e := range evs {
		t := time.UnixMilli(e.TS).Format(msLayout)
		if !e.Exact {
			t = "~" + t
		}
		pid, ppid := "-", "-"
		if e.PID != 0 {
			pid = fmt.Sprint(e.PID)
		}
		if e.PPID != 0 {
			ppid = fmt.Sprint(e.PPID)
		}
		user := e.User
		if user == "" {
			user = "-"
		} else if r := []rune(user); len(r) > 8 {
			user = string(r[:7]) + "+" // as ps cuts names
		}
		status, life, sentBy := e.Status, "", e.SentBy
		if e.LifeMS != nil {
			life = fmtDur(*e.LifeMS)
			if !e.Exact {
				life = ">" + life
			}
		}
		if r := []rune(sentBy); by > 0 && len(r) > by {
			sentBy = string(r[:by-1]) + "+"
		}
		text := e.Command
		if text == "" || e.Kind == "tcp" { // a connection's addresses, not its owner
			text = strings.TrimSpace(e.Detail)
		}
		fmt.Fprintln(w, eventsLine(t, e.Kind, pid, ppid, user, status, life, sentBy, text, by))
	}
}

func eventsLine(t, kind, pid, ppid, user, status, life, sentBy, text string, by int) string {
	l := fmt.Sprintf("%-24s %-7s %7s %7s %-8s %-9s %7s ", t, kind, pid, ppid, user, status, life)
	if by > 0 {
		l += fmt.Sprintf("%-*s ", by, sentBy)
	}
	return l + text
}

// shortKB is a size in KiB as top prints memory: 812K, 512M, 3.2G.
func shortKB(kb int64) string {
	switch {
	case kb >= 1<<20:
		return fmt.Sprintf("%.1fG", float64(kb)/(1<<20))
	case kb >= 1<<10:
		return fmt.Sprintf("%dM", kb>>10)
	}
	return fmt.Sprintf("%dK", kb)
}
