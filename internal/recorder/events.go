package recorder

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"clifr/internal/bpfproc"
	"clifr/internal/cnproc"
	"clifr/internal/procfs"
	"clifr/internal/store"
)

type evKind int

const (
	evFork evKind = iota + 1
	evExec
	evExit
	evOOM
	// evExecFail: an execve that failed (eBPF only): an execs row with its
	// error, nothing else about the process changes.
	evExecFail
)

// Event sources (the processes table's source column; "sample" otherwise).
const (
	srcEBPF   = "ebpf"
	srcCNProc = "proc_connector"
)

// procEvent is a process event from eBPF or the proc connector, with what
// was known about the process when it arrived (short-lived processes are
// gone by the next sample).
type procEvent struct {
	kind     evKind
	ts       int64 // wall clock, unix ms
	pid      int
	haveStat bool             // key and attrs are known
	key      procKey          // pid and start time
	attrs    store.ProcUpdate // comm, cmdline, uid, ppid, source; exec: exe, exec time
	tty      int
	sid      int
	pgrp     int
	// Exit (eBPF): exactly one of exitCode and signal is set; killer: who
	// sent signal, when known.
	exitCode, signal *int
	killer           *store.Killer
	// OOM: the victim's RSS at the kill, 0 if unknown.
	rssKB int64
	// Fork (eBPF): the command line is the parent's, set when the event is
	// applied.
	parentCmd bool
	// lite: recorded above the full event budget (command line cut).
	lite bool
	// Exec: the arguments separated by NULs when the command line cannot be
	// split back into them at spaces (bpfproc.Event.ArgsExact), "" otherwise
	// and when redaction changed the command line.
	args string
	// ExecFail: the error (-errno).
	ret int
}

// evProc is a process known only from events so far.
type evProc struct {
	ev       procEvent // latest fork/exec info
	exit     int64     // exit time, 0 if not seen
	exitCode *int
	signal   *int
	killer   *store.Killer
	oom      bool
	waited   bool // gone for one sample already (awaitExit)
}

// eventQueue is filled by the event reader goroutine and drained by each
// sample. Counters are cumulative, per recorder_stats source.
type eventQueue struct {
	mu sync.Mutex
	// The events in arrival order: full chunks of queueChunk, then list.
	// Chunks, not one slice: appending to a slice of half a million events
	// copies it into one twice the size (the first budgeted flood's heap
	// reached 1.2 GB that way, with 300 MB live).
	full     [][]procEvent
	list     []procEvent
	n        int   // events queued
	lost     int   // proc connector receive-buffer overruns
	overflow int64 // events refused by a full queue (queueCap)
	received map[string]int64
	reported map[string][2]int64     // received and dropped at the last report
	drops    func() map[string]int64 // eBPF: events the kernel side could not send
	progs    func() map[string][2]uint64
	// eBPF: flush asks the reader for every event sent so far; it signals
	// synced once they are queued. Nil for the proc connector.
	flush  func() error
	synced chan struct{}
	owed   bool // a sync timed out: its signal is still to come (sampling goroutine only)
}

// syncWait bounds how long a sample waits for the event reader.
const syncWait = 200 * time.Millisecond

// sync returns once the events sent before it are queued (or after
// syncWait). Most process events do not wake the reader (see OUTPUT in
// procevents.bpf.c), so without it an exit could arrive after the sample
// that found the process gone and be recorded as a second process.
// It returns false when the reader did not get there in time.
func (q *eventQueue) sync() bool {
	if q.flush == nil {
		return true
	}
	t := time.NewTimer(syncWait)
	defer t.Stop()
	wait := func() bool {
		select {
		case <-q.synced:
			q.owed = false
		case <-t.C:
			q.owed = true
		}
		return !q.owed
	}
	// The signal of an earlier sync that timed out says nothing about the
	// events sent since: take it before asking again.
	if q.owed && !wait() {
		return false
	}
	if q.flush() != nil {
		return true // the reader is closed: nothing more comes
	}
	return wait()
}

// recorder_stats sources for the eBPF programs' own cost (with --bpf-stats):
// runs and nanoseconds per program, in the events column.
const (
	statBPFRuns = "bpf_runs:"
	statBPFNS   = "bpf_ns:"
)

func newEventQueue() *eventQueue {
	return &eventQueue{received: map[string]int64{}, reported: map[string][2]int64{}}
}

// queueCap bounds the events waiting for the next sample (the budget keeps a
// flood well below it: this is the last resort); overflow counts the events
// it refused.
var queueCap = 500_000

const queueChunk = 4096

func (q *eventQueue) push(evs []procEvent, stat string, n int) {
	q.mu.Lock()
	if room := queueCap - q.n; len(evs) > room {
		q.overflow += int64(len(evs) - max(room, 0))
		evs = evs[:max(room, 0)]
	}
	for _, ev := range evs {
		if len(q.list) == cap(q.list) {
			if len(q.list) > 0 {
				q.full = append(q.full, q.list)
			}
			q.list = make([]procEvent, 0, queueChunk)
		}
		q.list = append(q.list, ev)
	}
	q.n += len(evs)
	q.received[stat] += int64(n)
	q.mu.Unlock()
}

func (q *eventQueue) take() ([][]procEvent, int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	l := append(q.full, q.list)
	q.full, q.list, q.n = nil, nil, 0
	return l, q.lost
}

// overflowed returns the events a full queue refused (cumulative).
func (q *eventQueue) overflowed() int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.overflow
}

// stats returns per source the events received and dropped since the last call.
func (q *eventQueue) stats(ts int64) []store.StatRow {
	var drops map[string]int64
	if q.drops != nil {
		drops = q.drops()
	}
	var progs map[string][2]uint64
	if q.progs != nil {
		progs = q.progs()
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	for name, v := range progs {
		q.received[statBPFRuns+name], q.received[statBPFNS+name] = int64(v[0]), int64(v[1])
	}
	if q.lost > 0 {
		drops = map[string]int64{srcCNProc: int64(q.lost)}
	}
	seen := map[string]bool{}
	var out []store.StatRow
	for _, m := range []map[string]int64{q.received, drops} {
		for src := range m {
			if seen[src] {
				continue
			}
			seen[src] = true
			now := [2]int64{q.received[src], drops[src]}
			prev := q.reported[src]
			out = append(out, store.StatRow{TS: ts, Source: src, Events: now[0] - prev[0], Dropped: now[1] - prev[1]})
			q.reported[src] = now
		}
	}
	return out
}

// startEvents starts the configured event source: eBPF, else (with
// "auto") the proc connector. Without either the recorder samples only.
func (r *Recorder) startEvents(ctx context.Context) (stop func(), err error) {
	mode := r.cfg.Events
	if mode == "" {
		mode = "auto"
	}
	if r.fs.Root != "/proc" || mode == "none" {
		r.db.SetMeta("events", "none")
		return func() {}, nil // fixtures: events would describe the real system
	}
	if mode == "auto" || mode == srcEBPF {
		src, err := bpfproc.Open(r.cfg.EBPF)
		if err == nil {
			oom := "oom"
			if !src.OOM {
				oom = "no oom tracepoint"
			}
			desc := fmt.Sprintf("ebpf (%s, fork/exec/exit %s, %s)", src.Buffer, src.Fork, oom)
			r.db.SetMeta("events", desc)
			r.log.Printf("process events: %s", desc)
			return r.runEBPF(ctx, src), nil
		}
		if mode == srcEBPF {
			return nil, fmt.Errorf("eBPF events: %w", err)
		}
		r.log.Warnf("eBPF unavailable, falling back to the proc connector: %v", err)
	}
	l, err := cnproc.Listen()
	if err != nil {
		if mode == srcCNProc {
			return nil, err
		}
		r.log.Warnf("proc connector unavailable (%v); short-lived processes between samples will be missed", err)
		r.db.SetMeta("events", "unavailable: "+err.Error())
		return func() {}, nil
	}
	r.db.SetMeta("events", srcCNProc)
	r.log.Printf("process events: proc connector")
	return r.runCNProc(ctx, l), nil
}

func (r *Recorder) runCNProc(ctx context.Context, l *cnproc.Listener) (stop func()) {
	r.events = newEventQueue()
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 64<<10)
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			default:
			}
			evs, err := l.Read(buf)
			if err != nil {
				r.log.Errorf("proc connector read: %v; continuing with sampling only", err)
				return
			}
			enriched := make([]procEvent, 0, len(evs))
			now := time.Now()
			for _, e := range evs {
				if pe, ok := r.enrichBudget(e, now); ok {
					enriched = append(enriched, pe)
				}
			}
			r.events.push(enriched, srcCNProc, len(evs))
			r.events.mu.Lock()
			r.events.lost = l.Lost
			r.events.mu.Unlock()
		}
	}()
	return func() {
		close(done)
		wg.Wait()
		l.Close()
	}
}

func (r *Recorder) runEBPF(ctx context.Context, src *bpfproc.Source) (stop func()) {
	r.events = newEventQueue()
	r.events.drops = func() map[string]int64 {
		out := map[string]int64{}
		for k, n := range src.Drops() {
			if n > 0 || k != 0 {
				out[ebpfStat(k)] = int64(n)
			}
		}
		if n := src.MissedRuns(); n > 0 {
			out["ebpf_missed_runs"] = int64(n)
		}
		return out
	}
	r.events.progs = src.ProgStats
	r.events.flush, r.events.synced = src.Flush, make(chan struct{}, 1)
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var batch []bpfproc.Event
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			default:
			}
			var err error
			batch, err = src.ReadBatch(batch[:0], time.Second)
			if err != nil && !errors.Is(err, bpfproc.ErrTimeout) && !errors.Is(err, bpfproc.ErrFlushed) {
				r.log.Errorf("eBPF event read: %v; continuing with sampling only", err)
				return
			}
			now := time.Now()
			for _, e := range batch {
				if pe, ok := r.fromBPF(e, now); ok {
					r.events.push([]procEvent{pe}, ebpfStat(e.Kind), 1)
				} else {
					r.events.push(nil, ebpfStat(e.Kind), 1)
				}
			}
			if errors.Is(err, bpfproc.ErrFlushed) {
				select {
				case r.events.synced <- struct{}{}:
				default:
				}
			}
		}
	}()
	return func() {
		close(done)
		wg.Wait()
		src.Close()
	}
}

func ebpfStat(k bpfproc.Kind) string { return "ebpf_" + k.String() }

// clockRef is one reading of both clocks, for converting the
// CLOCK_MONOTONIC times of a batch of events without two system calls each.
type clockRef struct{ wallMS, monoNS int64 }

func newClockRef() clockRef {
	var mono unix.Timespec
	unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono)
	return clockRef{time.Now().UnixMilli(), mono.Nano()}
}

// at converts a CLOCK_MONOTONIC event time to wall-clock unix ms.
func (c clockRef) at(monoNS uint64) int64 {
	return c.wallMS - max(c.monoNS-int64(monoNS), 0)/1e6
}

// wallMS converts a CLOCK_MONOTONIC event time to wall-clock unix ms.
func wallMS(monoNS uint64) int64 { return newClockRef().at(monoNS) }

// fromBPF turns an eBPF event into a procEvent. Exec, exit and (tp_btf)
// fork events carry the process's start time, so the key is exact without
// reading /proc; /proc is read only for what the event lacks.
func (r *Recorder) fromBPF(e bpfproc.Event, now time.Time) (procEvent, bool) {
	pe := procEvent{pid: e.PID, ts: wallMS(e.MonoNS)}
	if e.StartNS != 0 {
		pe.haveStat = true
		pe.key = procKey{pid: e.PID, start: r.boot + int64(e.StartTicks())*1000/procfs.ClockTicks}
		pe.attrs = store.ProcUpdate{PPID: e.PPID, UID: e.UID, Comm: e.Comm, Source: srcEBPF}
	}
	if (e.Kind == bpfproc.Exec || e.Kind == bpfproc.Exit || e.Kind == bpfproc.ExecFail) && pe.haveStat && r.procBudget.shedBorn(pe.key.start) {
		// Born while process events were only counted: its fork was
		// dropped, so the rest of it is too (a sample may still see it).
		r.procBudget.dropped(1)
		return pe, false
	}
	if e.Kind == bpfproc.Fork || e.Kind == bpfproc.Exec || e.Kind == bpfproc.ExecFail {
		var bytes int64
		if e.Kind != bpfproc.Fork {
			bytes = int64(max(e.ArgsLen, len(e.Cmdline)))
		}
		// An exec of a process recorded at its fork keeps it whole.
		t := r.procBudget.decide(now, bytes, e.Kind == bpfproc.Exec && pe.haveStat)
		if t != tierFull {
			r.procBudget.note(fmt.Sprintf("uid %d %s", e.UID, e.Comm))
		}
		if t == tierShed || t == tierLite && !pe.haveStat { // a classic fork needs /proc reads
			return pe, false
		}
		pe.lite = t == tierLite
	}
	switch e.Kind {
	case bpfproc.Fork:
		if !pe.haveStat { // classic tracepoint: look the child up like the proc connector does
			if st, err := r.fs.ReadStatus(e.PID); err == nil && st.Tgid != e.PID {
				return pe, false // a thread
			}
			pe = r.enrich(cnproc.Event{Kind: cnproc.Fork, PID: e.PID, TimestampNS: e.MonoNS})
			pe.attrs.Source = srcEBPF
			return pe, true
		}
		pe.kind = evFork
		// The child runs the parent's command line until it execs; it is
		// taken from the parent when the event is applied, not read from
		// /proc here (the largest /proc read at the busy load).
		pe.parentCmd = true
		if pe.lite {
			pe.tty, pe.sid, pe.pgrp = e.TTY, e.SID, e.PGRP // no /proc read above the budget
			break
		}
		r.eventTTY(&pe, e)
	case bpfproc.Exec:
		pe.kind = evExec
		pe.attrs.Cmdline, pe.attrs.Argv0Len = r.redact.Cmdline(e.Cmdline, e.Argv0Len)
		if pe.attrs.Cmdline == e.Cmdline && !pe.lite {
			pe.args = e.ArgsExact
		}
		pe.attrs.Exe, pe.attrs.ExecTS, pe.attrs.ExecCPU = e.Filename, pe.ts, e.CPU+1
		if pe.lite {
			pe.attrs.Cmdline, pe.attrs.Argv0Len = cutCmdline(pe.attrs.Cmdline, pe.attrs.Argv0Len)
			if e.HaveTTY {
				pe.tty, pe.sid, pe.pgrp = e.TTY, e.SID, e.PGRP
			}
			break
		}
		if e.ArgsTruncated {
			if full, argv0, err := r.readCmdline(e.PID); err == nil && full != "" {
				pe.attrs.Cmdline, pe.attrs.Argv0Len = full, argv0
			}
		}
		r.eventTTY(&pe, e)
	case bpfproc.ExecFail:
		if !pe.haveStat {
			return pe, false
		}
		pe.kind, pe.ret = evExecFail, e.Ret
		pe.attrs.Cmdline, pe.attrs.Argv0Len = r.redact.Cmdline(e.Cmdline, e.Argv0Len)
		if pe.attrs.Cmdline == e.Cmdline && !pe.lite {
			pe.args = e.ArgsExact
		}
		pe.attrs.Exe, pe.attrs.ExecTS, pe.attrs.ExecCPU = e.Filename, pe.ts, e.CPU+1
		if pe.lite {
			pe.attrs.Cmdline, pe.attrs.Argv0Len = cutCmdline(pe.attrs.Cmdline, pe.attrs.Argv0Len)
		}
	case bpfproc.Exit:
		pe.kind = evExit
		if e.HaveTTY { // a process seen only at its exit is stored from this event
			pe.tty, pe.sid, pe.pgrp = e.TTY, e.SID, e.PGRP
		}
		code, sig := e.ExitStatus()
		if sig != 0 {
			pe.signal = &sig
			if e.HaveKiller {
				pe.killer = &store.Killer{PID: e.KillerPID, UID: e.KillerUID, Comm: e.KillerComm}
			}
		} else {
			pe.exitCode = &code
		}
	case bpfproc.OOM:
		pe.kind = evOOM
		// The victim is being killed: read what /proc still shows right now.
		if st, err := r.fs.ReadStat(e.PID); err == nil {
			pe.haveStat = true
			pe.key = procKey{pid: e.PID, start: r.boot + int64(st.StartTime)*1000/procfs.ClockTicks}
			pe.attrs = store.ProcUpdate{PPID: st.PPID, Comm: st.Comm, Source: srcEBPF}
			pe.tty, pe.sid, pe.pgrp = st.TTY, st.Session, st.PGRP
			pe.attrs.Cmdline, pe.attrs.Argv0Len, _ = r.readCmdline(e.PID)
			if _, res, _, err := r.fs.ReadStatm(e.PID); err == nil {
				pe.rssKB = res * int64(pageKB)
			}
		}
		if e.RSSKB > 0 {
			pe.rssKB = int64(e.RSSKB)
		}
	default:
		return pe, false
	}
	return pe, true
}

// parentCmdline is the command line of the process ppid as the events
// applied so far leave it: the one a child sees right after its fork, since
// events are applied in order. A parent the recorder does not know yet is
// read from /proc.
func (r *Recorder) parentCmdline(ppid int) (string, int) {
	if e := r.byPID[ppid]; e != nil && e.exit == 0 {
		return e.upd.Cmdline, e.upd.Argv0Len
	}
	if k, ok := r.evByPID[ppid]; ok {
		if ep := r.evProcs[k]; ep != nil && ep.exit == 0 {
			return ep.ev.attrs.Cmdline, ep.ev.attrs.Argv0Len
		}
	}
	cmd, argv0, _ := r.readCmdline(ppid)
	return cmd, argv0
}

// eventTTY sets terminal, session and process group from the event, or
// from /proc/<pid>/stat on kernels where the event lacks them.
func (r *Recorder) eventTTY(pe *procEvent, e bpfproc.Event) {
	if e.HaveTTY {
		pe.tty, pe.sid, pe.pgrp = e.TTY, e.SID, e.PGRP
		return
	}
	if st, err := r.fs.ReadStat(pe.pid); err == nil {
		pe.tty, pe.sid, pe.pgrp = st.TTY, st.Session, st.PGRP
	}
}

// enrichBudget applies the event budget to a proc connector event: above
// the full budget only its stat is read (no command line); above the
// maximum, nothing (fork, exec: dropped; exit: no /proc read, so an unknown
// process's exit does not become a row).
func (r *Recorder) enrichBudget(e cnproc.Event, now time.Time) (procEvent, bool) {
	switch e.Kind {
	case cnproc.Fork, cnproc.Exec:
		t := r.procBudget.decide(now, 0)
		if t == tierFull {
			return r.enrich(e), true
		}
		r.procBudget.note("uid ? (proc connector)")
		if t == tierShed {
			return procEvent{}, false
		}
		pe := r.enrich(cnproc.Event{Kind: cnproc.Exit, PID: e.PID, TimestampNS: e.TimestampNS}) // stat only
		pe.kind, pe.exitCode, pe.signal, pe.lite = evFork, nil, nil, true
		if !pe.haveStat {
			return pe, false
		}
		if r.procBudget.shedBorn(pe.key.start) {
			r.procBudget.dropped(1)
			return pe, false
		}
		if status, err := r.fs.ReadStatus(e.PID); err == nil {
			pe.attrs.UID = status.UID // no command line above the budget, but the user
		}
		if e.Kind == cnproc.Exec {
			pe.kind, pe.attrs.ExecTS = evExec, pe.ts
		}
		return pe, true
	case cnproc.Exit:
		r.procBudget.mu.Lock()
		shedding := len(r.procBudget.ranges) > 0 && now.UnixMilli()-r.procBudget.ranges[len(r.procBudget.ranges)-1][1] < budgetWindow.Milliseconds()
		r.procBudget.mu.Unlock()
		if shedding {
			code, sig := e.ExitStatus()
			pe := procEvent{kind: evExit, pid: e.PID, ts: wallMS(e.TimestampNS)}
			if sig != 0 {
				pe.signal = &sig
			} else {
				pe.exitCode = &code
			}
			return pe, true
		}
		pe := r.enrich(e)
		if pe.haveStat && r.procBudget.shedBorn(pe.key.start) {
			r.procBudget.dropped(1)
			return pe, false
		}
		return pe, true
	}
	pe := r.enrich(e)
	if e.Kind == cnproc.Exec && pe.haveStat && r.procBudget.shedBorn(pe.key.start) {
		r.procBudget.dropped(1)
		return pe, false
	}
	return pe, true
}

// enrich turns a proc connector event into a procEvent, reading the
// process's stat (and status/cmdline for fork and exec) right away.
// Failures are fine: the process may already be gone.
func (r *Recorder) enrich(e cnproc.Event) procEvent {
	kind := map[cnproc.Kind]evKind{cnproc.Fork: evFork, cnproc.Exec: evExec, cnproc.Exit: evExit}[e.Kind]
	pe := procEvent{kind: kind, pid: e.PID, ts: wallMS(e.TimestampNS)}
	if kind == evExit { // exactly one of exitCode and signal, as from eBPF
		if code, sig := e.ExitStatus(); sig != 0 {
			pe.signal = &sig
		} else {
			pe.exitCode = &code
		}
	}
	st, err := r.fs.ReadStat(e.PID)
	if err != nil {
		return pe
	}
	pe.haveStat = true
	pe.key = procKey{pid: e.PID, start: r.boot + int64(st.StartTime)*1000/procfs.ClockTicks}
	pe.attrs = store.ProcUpdate{PPID: st.PPID, Comm: st.Comm, Source: srcCNProc}
	pe.tty, pe.sid, pe.pgrp = st.TTY, st.Session, st.PGRP
	if kind == evExit {
		return pe
	}
	if status, err := r.fs.ReadStatus(e.PID); err == nil {
		pe.attrs.UID = status.UID
	}
	pe.attrs.Cmdline, pe.attrs.Argv0Len, _ = r.readCmdline(e.PID)
	if kind == evExec {
		pe.attrs.ExecTS = pe.ts
	}
	return pe
}

// applyEvents folds queued events into the trackers. It runs at the start
// of a sample, before the process walk.
func (r *Recorder) applyEvents(ts int64, b *store.Batch) int {
	if r.events == nil {
		return 0
	}
	r.events.sync()
	n, lost := r.applyQueued(b)
	r.afterFlood("processes", r.procBudget.report(ts, "processes"), b)
	if n := r.events.overflowed(); n > r.overflowReported {
		b.Guard = append(b.Guard, store.GuardEvent{TS: ts, Kind: "events_lost",
			Detail: fmt.Sprintf("event queue full (%d events waiting for a sample): %d process events dropped", queueCap, n-r.overflowReported)})
		r.overflowReported = n
	}
	if lost > r.lostReported {
		b.Guard = append(b.Guard, store.GuardEvent{TS: ts, Kind: "events_lost",
			Detail: "proc connector receive buffer overflowed; some process events were dropped"})
		r.lostReported = lost
	}
	return n
}

// applyQueued folds the events queued now into the trackers.
func (r *Recorder) applyQueued(b *store.Batch) (n, lost int) {
	evs, lost := r.events.take()
	for _, chunk := range evs {
		n += len(chunk)
		for _, ev := range chunk {
			r.applyEvent(ev, b)
		}
	}
	return n, lost
}

// applyLateExits runs after the process walk: a process that ended after
// applyEvents is gone from /proc, its exit event still in the queue. Closed
// without it, the exit became a second row when it came (2026-12-29: 13 of
// 9,651 processes in a test where one ended every 5 ms). The kernel sends
// the event before the process leaves /proc, so after a sync it is here.
// It returns false when the reader is behind (a busy machine): exits may
// still come, and the processes gone wait for the next sample (awaitExit).
func (r *Recorder) applyLateExits(b *store.Batch) (n int, synced bool) {
	if r.events == nil {
		return 0, true
	}
	gone := false
	for _, e := range r.procs {
		gone = gone || e.gen != r.gen && e.exit == 0
	}
	for _, ep := range r.evProcs { // the walk has adopted those alive
		gone = gone || ep.exit == 0
	}
	if !gone {
		return 0, true
	}
	synced = r.events.sync()
	n, _ = r.applyQueued(b) // events_lost: at the next sample
	return n, synced
}

// endedKeep is how long endedProcs remembers a process, at least.
const endedKeep = 5 * time.Second

// endedProcs remembers the processes written with their exit a moment ago.
// Two threads of a process that end together can both find that no thread is
// left and both send its exit, a few ms apart on a busy machine: without
// this, the second one after the row was written became a second row.
type endedProcs struct {
	cur, prev map[procKey]struct{}
	since     time.Time // of cur
}

func (e *endedProcs) add(key procKey, now time.Time) {
	if e.cur == nil || now.Sub(e.since) >= endedKeep {
		e.prev, e.cur, e.since = e.cur, map[procKey]struct{}{}, now
	}
	e.cur[key] = struct{}{}
}

func (e *endedProcs) has(key procKey) bool {
	_, a := e.cur[key]
	_, b := e.prev[key]
	return a || b
}

// awaitExit reports whether a process that is gone, its exit unknown, stays
// open until the next sample: once at most (waited), as its exit event may
// have been lost.
func (r *Recorder) awaitExit(waited *bool) bool {
	if r.exitsSynced || *waited {
		return false
	}
	*waited = true
	return true
}

// applyEvent folds one queued event into the trackers.
func (r *Recorder) applyEvent(ev procEvent, b *store.Batch) {
	if ev.kind == evExecFail {
		b.Execs = append(b.Execs, store.ExecRow{TS: ev.ts, PID: ev.key.pid, StartTime: ev.key.start, PPID: ev.attrs.PPID,
			UID: ev.attrs.UID, Comm: ev.attrs.Comm, Exe: ev.attrs.Exe, Cmdline: ev.attrs.Cmdline, Argv0Len: ev.attrs.Argv0Len,
			Args: ev.args, CPU: ev.attrs.ExecCPU, Ret: ev.ret})
		return
	}
	{
		switch ev.kind {
		case evFork, evExec:
			if !ev.haveStat {
				return // gone before we could read it: nothing reliable to store
			}
			if ev.parentCmd {
				ev.attrs.Cmdline, ev.attrs.Argv0Len = r.parentCmdline(ev.attrs.PPID)
				if ev.lite {
					ev.attrs.Cmdline, ev.attrs.Argv0Len = cutCmdline(ev.attrs.Cmdline, ev.attrs.Argv0Len)
				}
			}
			if e := r.procs[ev.key]; e != nil {
				if ev.kind == evExec {
					r.follow.execed(ev.key, ev.attrs)
				}
				if ev.kind == evExec { // a sampled process exec'd: new command line
					if e.upd.ExecTS != 0 { // its previous exec, now replaced
						b.Execs = append(b.Execs, execRowOf(e.key, e.upd, e.execArgs))
					}
					e.execArgs = ev.args
					u := e.upd
					u.Comm, u.Cmdline, u.Argv0Len, u.UID, u.Exe, u.ExecTS, u.ExecCPU = ev.attrs.Comm, ev.attrs.Cmdline, ev.attrs.Argv0Len,
						ev.attrs.UID, ev.attrs.Exe, ev.attrs.ExecTS, ev.attrs.ExecCPU
					u.Label = r.readLabel(ev.pid, u.Label) // an exec can change it (SELinux transitions)
					// A process changes network namespace by setns or unshare,
					// which tools do just before an exec (ip netns exec,
					// container runtimes): read at the exec, not on fd walks.
					u.NetNS = r.readNetNS(ev.pid, u.NetNS)
					u.CmdlinePad = 1 // a new argument area
					if u != e.upd {
						e.upd = u
						b.ProcUpdates = append(b.ProcUpdates, u)
					}
				}
				return
			}
			if prev := r.evProcs[ev.key]; prev != nil && ev.kind == evExec && prev.ev.kind == evExec && prev.ev.attrs.ExecTS != 0 {
				b.Execs = append(b.Execs, execRowOf(prev.ev.key, prev.ev.attrs, prev.ev.args)) // replaced by this one
			}
			if r.evProcs[ev.key] == nil {
				r.follow.started(ev.key, ev.attrs)
			}
			if ev.kind == evExec {
				r.follow.execed(ev.key, ev.attrs)
			}
			ep := r.evProc(ev)
			if ep.ev.kind == 0 || ev.kind == evExec || ep.ev.attrs.Cmdline == "" {
				ep.ev = ev
			}
		case evExit:
			key, ok := r.keyOf(ev)
			if !ok {
				return
			}
			if e := r.procs[key]; e != nil {
				r.followExit(key, e.upd, ev, e.oom, e.exit != 0)
				e.exit = ev.ts
				if ev.exitCode != nil || ev.signal != nil {
					b.ProcExits = append(b.ProcExits, store.ProcExit{ID: e.id, ExitTS: &ev.ts, ExitCode: ev.exitCode, Signal: ev.signal, Killer: ev.killer})
				}
				return
			}
			ep := r.evProcs[key]
			if ep == nil {
				if !ev.haveStat {
					return
				}
				if r.procBudget.shedBorn(key.start) {
					r.procBudget.dropped(1) // its fork was only counted (event budget)
					return
				}
				if r.ended.has(key) {
					return // a second exit event of a process already written
				}
				ep = r.evProc(ev) // eBPF: seen only at its exit, which says who it was
				r.follow.started(key, ev.attrs)
			}
			r.followExit(key, ep.ev.attrs, ev, ep.oom, ep.exit != 0)
			ep.exit, ep.exitCode, ep.signal, ep.killer = ev.ts, ev.exitCode, ev.signal, ev.killer
		case evOOM:
			r.applyOOM(ev, b)
		}
	}
}

// execRowOf is the execs row (schema 17) of a process's exec that a later
// exec replaced: u holds that exec's attributes.
func execRowOf(key procKey, u store.ProcUpdate, args string) store.ExecRow {
	return store.ExecRow{TS: u.ExecTS, PID: key.pid, StartTime: key.start, PPID: u.PPID, UID: u.UID,
		Comm: u.Comm, Exe: u.Exe, Cmdline: u.Cmdline, Argv0Len: u.Argv0Len, Args: args, CPU: u.ExecCPU}
}

// evProc returns (creating it if needed) the event-only process for ev.
func (r *Recorder) evProc(ev procEvent) *evProc {
	ep := r.evProcs[ev.key]
	if ep == nil {
		ep = &evProc{ev: ev}
		r.evProcs[ev.key] = ep
	}
	r.evByPID[ev.pid] = ev.key
	return ep
}

// keyOf finds the process an event refers to.
func (r *Recorder) keyOf(ev procEvent) (procKey, bool) {
	if ev.haveStat {
		return ev.key, true
	}
	if key, ok := r.evByPID[ev.pid]; ok {
		return key, true
	}
	if e := r.byPID[ev.pid]; e != nil {
		return e.key, true
	}
	return procKey{}, false
}

// applyOOM records an OOM kill and, for a sampled victim, a process sample
// at the kill with its RSS then, so ps shows its memory at the kill.
func (r *Recorder) applyOOM(ev procEvent, b *store.Batch) {
	o := store.OOMEvent{TS: ev.ts, PID: ev.pid, Comm: ev.attrs.Comm, RSSKB: ev.rssKB}
	key, ok := r.keyOf(ev)
	if ok {
		o.StartTime = key.start
	}
	if e := r.procs[key]; ok && e != nil {
		if o.Comm == "" {
			o.Comm = e.upd.Comm
		}
		if ev.rssKB > 0 && e.hasSamp {
			s := e.sample
			s.TS, s.RSSKB = ev.ts, ev.rssKB
			b.ProcSamples = append(b.ProcSamples, s)
			e.sample = s
			o.Snapshot = true
		}
		e.oom = true
		b.ProcExits = append(b.ProcExits, store.ProcExit{ID: e.id, OOMKilled: true})
	} else if ok {
		ep := r.evProcs[key]
		if ep == nil && ev.haveStat {
			ep = r.evProc(ev)
		}
		if ep != nil {
			ep.oom = true
		}
	}
	r.followOOM(o, key, ev)
	b.OOMEvents = append(b.OOMEvents, o)
}

// flushEventProcs writes processes that only events saw (they started and
// exited between samples). It runs after the process walk, which adopts
// event-known processes that are still alive.
// A process with no exit event is kept for one more sample if its event is
// recent, since it may have been forked after the walk listed /proc.
func (r *Recorder) flushEventProcs(ts int64, b *store.Batch) {
	r.flushEvProcs(ts, b, false)
}

// drainEvents folds the queued process events into the trackers between
// samples (every tcpDrainEvery), and writes the processes that have exited
// to the pending batch: a flood's events then wait seconds, not a whole
// sample interval (applying 30 s of them at once made the heap jump by
// hundreds of MB at every sample). Processes still running wait for the
// sample, which may adopt them.
func (r *Recorder) drainEvents() {
	if r.events == nil {
		return
	}
	if r.follow.on() {
		r.events.sync() // someone reads along: the events waiting in the kernel's buffer too
	}
	evs, _ := r.events.take()
	for _, chunk := range evs {
		for _, ev := range chunk {
			r.applyEvent(ev, &r.pending)
		}
	}
	r.flushEvProcs(time.Now().UnixMilli(), &r.pending, true)
}

func (r *Recorder) flushEvProcs(ts int64, b *store.Batch, exitedOnly bool) {
	for key, ep := range r.evProcs {
		ev := ep.ev
		if ep.exit == 0 && (exitedOnly || ev.ts > ts-1000) {
			continue
		}
		if ep.exit == 0 && ts != openRowsFlushAll && r.awaitExit(&ep.waited) {
			continue
		}
		row := store.ProcRow{ID: r.nextID("processes"), PID: key.pid, StartTime: key.start,
			PPID: ev.attrs.PPID, UID: ev.attrs.UID, RUID: ev.attrs.UID, RGID: -1, Comm: ev.attrs.Comm, Cmdline: ev.attrs.Cmdline, Argv0Len: ev.attrs.Argv0Len,
			TTY: ev.tty, SID: ev.sid, PGRP: ev.pgrp, FirstSeen: key.start, Source: ev.attrs.Source,
			Exe: ev.attrs.Exe, ExecCPU: ev.attrs.ExecCPU, ExitCode: ep.exitCode, Signal: ep.signal, Killer: ep.killer, OOMKilled: ep.oom}
		if ev.attrs.ExecTS != 0 {
			row.ExecTS = &ev.attrs.ExecTS
		}
		last := key.start
		if ep.exit != 0 {
			last = ep.exit
			row.Ended = &last
			if ep.exitCode != nil || ep.signal != nil {
				row.ExitTS = &last
			}
		}
		row.LastSeen = &last
		b.ProcInserts = append(b.ProcInserts, row)
		if ep.exit != 0 {
			r.ended.add(key, time.Now())
		}
		delete(r.evProcs, key)
		if r.evByPID[key.pid] == key {
			delete(r.evByPID, key.pid)
		}
	}
}
