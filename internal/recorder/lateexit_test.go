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
