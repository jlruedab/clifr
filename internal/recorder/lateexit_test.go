package recorder

import (
	"testing"
	"time"

	"clifr/internal/duck"
	"clifr/internal/store"
)

// Processes that end while the sample runs: gone from /proc in its walk,
// their exit events queued after it read the events. One row each, with its
// end, for a sampled process and for one known from events only.
func TestLateExit(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "alpha", 100, 5)
	r, dataDir := newTestRecorder(t, fp.root)
	r.events = newEventQueue()
	r.events.synced = make(chan struct{}, 1)
	r.events.flush = func() error { r.events.synced <- struct{}{}; return nil }
	t1 := time.UnixMilli(1790001000000)
	must(t, r.sample(t1, true))

	fp.remove(10)
	t2 := t1.Add(30 * time.Second)
	ended, code := t2.UnixMilli()+3, 7
	event := func(kind evKind, pid int, start, ts int64) procEvent {
		ev := procEvent{kind: kind, pid: pid, ts: ts, haveStat: true, key: procKey{pid: pid, start: start},
			attrs: store.ProcUpdate{PPID: 1, Comm: "p", Source: srcEBPF}}
		if kind == evExit {
			ev.exitCode = &code
		} else {
			ev.attrs.Cmdline, ev.attrs.ExecTS = "p --long", ts
		}
		return ev
	}
	born := t2.UnixMilli() - 5000
	r.events.push([]procEvent{event(evExec, 20, born, born)}, "ebpf_exec", 1)
	syncs := 0
	r.events.flush = func() error {
		if syncs++; syncs == 2 { // the first is before the walk
			r.events.push([]procEvent{event(evExit, 10, r.boot+1000, ended), event(evExit, 20, born, ended)}, "ebpf_exit", 2)
		}
		r.events.synced <- struct{}{}
		return nil
	}
	must(t, r.sample(t2, false))
	if syncs != 2 {
		t.Errorf("%d syncs in the sample", syncs)
	}
	must(t, r.sample(t2.Add(30*time.Second), false))
	if syncs != 3 {
		t.Errorf("a sample with nothing gone synced %d times", syncs-2)
	}
	must(t, r.shutdown())
	r.db.Close()

	db, err := duck.Open(dataDir)
	must(t, err)
	defer db.Close()
	for _, c := range []struct {
		pid int
		cmd string
	}{{10, "/bin/alpha -x"}, {20, "p --long"}} {
		var n int
		var cmd string
		var end, exit int64
		must(t, db.QueryRow(`SELECT count(*), any_value(cmdline), COALESCE(any_value(ended), 0), COALESCE(any_value(exit_code), -1) FROM processes WHERE pid = ?`, c.pid).
			Scan(&n, &cmd, &end, &exit))
		if n != 1 || cmd != c.cmd || end != ended || exit != 7 {
			t.Errorf("pid %d: %d rows, %q, ended %d (want %d), exit %d", c.pid, n, cmd, end, ended, exit)
		}
	}
}

// The event reader is behind (a busy machine) and the sync after the walk
// times out: the processes gone wait one sample for their exits, which then
// come. An exit that never comes holds its process for that one sample.
func TestLateExitReaderBehind(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "alpha", 100, 5)
	fp.set(11, "lost", 100, 5)
	r, dataDir := newTestRecorder(t, fp.root)
	r.events = newEventQueue()
	r.events.synced = make(chan struct{}, 1)
	signal := func() error { r.events.synced <- struct{}{}; return nil }
	r.events.flush = signal
	t1 := time.UnixMilli(1790001000000)
	must(t, r.sample(t1, true))

	fp.remove(10)
	fp.remove(11)
	t2 := t1.Add(30 * time.Second)
	born, ended, code := t2.UnixMilli()-5000, t2.UnixMilli()-3, 7
	ev := func(kind evKind, pid int, start, ts int64) procEvent {
		e := procEvent{kind: kind, pid: pid, ts: ts, haveStat: true, key: procKey{pid: pid, start: start},
			attrs: store.ProcUpdate{PPID: 1, Comm: "p", Source: srcEBPF}}
		if kind == evExit {
			e.exitCode = &code
		} else {
			e.attrs.Cmdline, e.attrs.ExecTS = "p --long", ts
		}
		return e
	}
	r.events.push([]procEvent{ev(evExec, 20, born, born)}, "ebpf_exec", 1)
	n := 0
	r.events.flush = func() error { // answers the sync before the walk, not the one after
		if n++; n == 1 {
			return signal()
		}
		return nil
	}
	must(t, r.sample(t2, false))
	if !r.events.owed || r.exitsSynced {
		t.Errorf("owed %v, synced %v after a sync that timed out", r.events.owed, r.exitsSynced)
	}
	if len(r.procs) != 2 || len(r.evProcs) != 1 {
		t.Errorf("%d and %d processes wait, want 2 and 1", len(r.procs), len(r.evProcs))
	}

	r.events.push([]procEvent{ev(evExit, 10, r.boot+1000, ended), ev(evExit, 20, born, ended)}, "ebpf_exit", 2)
	signal() // the earlier sync's, late
	r.events.flush = signal
	must(t, r.sample(t2.Add(30*time.Second), false))
	if len(r.procs) != 0 || len(r.evProcs) != 0 {
		t.Errorf("%d and %d processes still open", len(r.procs), len(r.evProcs))
	}
	must(t, r.shutdown())
	r.db.Close()

	db, err := duck.Open(dataDir)
	must(t, err)
	defer db.Close()
	for _, c := range []struct {
		pid         int
		ended, last int64
	}{{10, ended, t1.UnixMilli()}, {11, 0, t1.UnixMilli()}, {20, ended, ended}} {
		var n int
		var end, last int64
		must(t, db.QueryRow(`SELECT count(*), COALESCE(any_value(ended), 0), any_value(last_seen) FROM processes WHERE pid = ?`, c.pid).Scan(&n, &end, &last))
		if n != 1 || end != c.ended || last != c.last {
			t.Errorf("pid %d: %d rows, ended %d (want %d), last seen %d (want %d)", c.pid, n, end, c.ended, last, c.last)
		}
	}
}

// The signal of a sync that timed out does not answer the next one.
func TestSyncStaleSignal(t *testing.T) {
	q := newEventQueue()
	q.synced = make(chan struct{}, 1)
	flushes := 0
	q.flush = func() error { flushes++; return nil }
	if q.sync() || !q.owed {
		t.Fatal("a sync without an answer reported success")
	}
	if q.sync() || flushes != 1 {
		t.Errorf("asked again (%d times) before the first answer", flushes)
	}
	q.synced <- struct{}{} // the first one's
	if q.sync() || flushes != 2 {
		t.Errorf("the first answer was taken for the second sync's (%d flushes)", flushes)
	}
	q.synced <- struct{}{}
	q.flush = func() error { q.synced <- struct{}{}; return nil }
	if !q.sync() || q.owed {
		t.Error("not in step again after the late answers")
	}
}

// Two threads that end together can both send the process's exit. The second
// one, after the row was written, makes no second row: neither for a process
// known from events only (written between samples) nor for a sampled one.
func TestExitTwice(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "alpha", 100, 5)
	r, dataDir := newTestRecorder(t, fp.root)
	r.events = newEventQueue()
	t1 := time.UnixMilli(1790001000000)
	must(t, r.sample(t1, true))
	fp.remove(10)
	born, ended, code := t1.UnixMilli()+1000, t1.UnixMilli()+2000, 7
	exit := func(pid int, start, ts int64) procEvent {
		return procEvent{kind: evExit, pid: pid, ts: ts, haveStat: true, key: procKey{pid: pid, start: start},
			attrs: store.ProcUpdate{PPID: 1, Comm: "p", Source: srcEBPF}, exitCode: &code}
	}
	r.events.push([]procEvent{exit(10, r.boot+1000, ended), exit(20, born, ended)}, "ebpf_exit", 2)
	r.drainEvents() // writes 20
	r.events.push([]procEvent{exit(20, born, ended+2)}, "ebpf_exit", 1)
	must(t, r.sample(t1.Add(30*time.Second), false)) // closes 10
	r.events.push([]procEvent{exit(10, r.boot+1000, ended+2)}, "ebpf_exit", 1)
	must(t, r.sample(t1.Add(60*time.Second), false))
	must(t, r.shutdown())
	r.db.Close()

	db, err := duck.Open(dataDir)
	must(t, err)
	defer db.Close()
	for _, pid := range []int{10, 20} {
		var n int
		var end int64
		must(t, db.QueryRow(`SELECT count(*), COALESCE(any_value(ended), 0) FROM processes WHERE pid = ?`, pid).Scan(&n, &end))
		if n != 1 || end != ended {
			t.Errorf("pid %d: %d rows, ended %d, want 1 and %d", pid, n, end, ended)
		}
	}
}

func TestEndedProcs(t *testing.T) {
	var e endedProcs
	k := func(pid int) procKey { return procKey{pid: pid, start: 1} }
	t0 := time.Unix(1790001000, 0)
	e.add(k(1), t0)
	e.add(k(2), t0.Add(endedKeep))
	if !e.has(k(1)) || !e.has(k(2)) || e.has(k(3)) {
		t.Error("forgotten too early, or never known")
	}
	e.add(k(3), t0.Add(2*endedKeep))
	if e.has(k(1)) || !e.has(k(2)) {
		t.Error("kept too long, or forgotten too early")
	}
}
