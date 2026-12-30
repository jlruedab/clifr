package recorder

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"clifr/internal/live"
	"clifr/internal/store"
)

// A start waits for its exec, at most followHold; a second exit event of the
// same process replaces the first; a signal's sender is named after its end.
func TestFollower(t *testing.T) {
	r := &Recorder{follow: newFollower(), procs: map[procKey]*procEntry{}, byPID: map[int]*procEntry{}, evProcs: map[procKey]*evProc{}, evByPID: map[int]procKey{}}
	f := &r.follow
	a, b := procKey{pid: 1, start: 1000}, procKey{pid: 2, start: 2000}
	f.started(a, store.ProcUpdate{Comm: "sh"})
	if len(f.starts) != 0 {
		t.Fatal("held without a reader")
	}
	f.hub = activeHub(t)
	f.started(a, store.ProcUpdate{Comm: "sh", Cmdline: "sh"})
	f.started(b, store.ProcUpdate{Comm: "sh", Cmdline: "sh"})
	if len(f.out) != 0 {
		t.Fatal("a start before its exec")
	}
	f.execed(a, store.ProcUpdate{Comm: "ls", Cmdline: "ls -l"})
	f.execed(a, store.ProcUpdate{Comm: "cat", Cmdline: "cat"}) // a later exec: no event
	if len(f.out) != 1 || f.out[0].Cmdline != "ls -l" || f.out[0].TS != 1000 {
		t.Fatalf("%+v", f.out)
	}
	h := f.starts[b]
	h.since = time.Now().Add(-followHold)
	f.starts[b] = h
	f.out = nil
	f.steps = []clockStep{{ts: 1500, d: 100}} // before b started, after a
	sig, code := 9, 0
	r.followExit(b, store.ProcUpdate{Comm: "kill", Cmdline: "kill -9 1"}, procEvent{ts: 3000, exitCode: &code}, false, false)
	r.followExit(a, store.ProcUpdate{Comm: "cat", Cmdline: "cat"}, procEvent{ts: 3001, signal: &sig, killer: &store.Killer{PID: 2, Comm: "kill"}}, false, false)
	r.followExit(a, store.ProcUpdate{Comm: "cat", Cmdline: "cat"}, procEvent{ts: 3002, signal: &sig}, false, true)
	if len(f.out) != 3 || f.out[0].Kind != "start" || f.out[0].PID != 2 || f.out[1].Kind != "exit" || f.out[1].StartMS != 2100 ||
		f.out[2].TS != 3002 || f.out[2].StartMS != 1000 {
		t.Fatalf("%+v", f.out)
	}
	if u, ok := r.known(2, 0); !ok || u.Cmdline != "kill -9 1" {
		t.Errorf("the sender that ended: %+v %v", u, ok)
	}
	if _, ok := r.known(2, 999); ok {
		t.Error("another process with that pid")
	}
	f.hub = newFollower().hub // the reader left
	r.followRest(nil)
	if len(f.out)+len(f.starts) != 0 || f.ended[0] != nil {
		t.Errorf("kept without a reader: %+v", f)
	}
}

func activeHub(t *testing.T) *live.Hub {
	h := live.NewHub()
	t.Cleanup(h.Listen())
	return h
}

// A flush between a connect's first event and the one with its address: the
// connection is published once it has one, for everybody.
func TestFollowOpenAddress(t *testing.T) {
	r := &Recorder{follow: newFollower(), byPID: map[int]*procEntry{}, evProcs: map[procKey]*evProc{}, evByPID: map[int]procKey{}}
	f := &r.follow
	f.hub = activeHub(t)
	c := &tconn{row: store.TCPConn{ID: 1, Source: store.SrcEBPF, Direction: store.DirActive, OpenTS: 5}}
	f.opened(c)
	r.followFlushed()
	if len(f.opens) != 1 {
		t.Fatal("dropped without an address")
	}
	a := store.AddrOf(netip.MustParseAddr("10.0.0.1"))
	c.row.Family, c.row.LAddr, c.row.LPort, c.row.RAddr, c.row.RPort = 4, a, 4001, a, 443
	f.releaseOpen(r, 1)
	if len(f.opens) != 0 || len(f.out) != 1 || f.out[0].Detail != "connect 10.0.0.1:4001 -> 10.0.0.1:443" {
		t.Fatalf("%+v", f.out)
	}
	// One that failed before it had an address leaves nothing behind.
	d := &tconn{row: store.TCPConn{ID: 2, Source: store.SrcEBPF, Direction: store.DirActive, OpenTS: 6}}
	f.opened(d)
	d.row.CloseTS = 7
	r.followClosed(d)
	if len(f.opens) != 0 || len(f.out) != 1 {
		t.Fatalf("%d held, %+v", len(f.opens), f.out)
	}
}

// A mount or unit that changed while the files were written is not in them:
// it comes after the mark (before it, the reader would look for it there).
func TestFollowChangedInFlush(t *testing.T) {
	r := &Recorder{follow: newFollower(), byPID: map[int]*procEntry{}, evProcs: map[procKey]*evProc{}, evByPID: map[int]procKey{}}
	r.mounts, r.units = &mountWatch{}, &unitWatch{}
	sock := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := (&live.Server{Hub: r.Hub(), Logf: t.Logf}).HTTPServer()
	go srv.Serve(l)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := live.Follow(ctx, sock, []string{"mount", "unit"}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now().UnixMilli()
	change := func(name string) {
		r.mounts.pending = append(r.mounts.pending, store.MountEvent{TS: now, Action: "mount", Point: "/" + name})
		r.units.evs = append(r.units.evs, live.Event{TS: now, Kind: "unit", Exact: true, Detail: name})
	}
	change("before")
	r.followRest(nil)
	change("during")
	r.followFlushed()
	r.followRest(nil)
	var got []string
	for len(got) < 5 {
		e, err := s.Next()
		if err != nil {
			t.Fatalf("%v after %q", err, got)
		}
		if e.Kind != live.KindHello {
			got = append(got, e.Kind+" "+strings.Fields(e.Detail + " -")[0])
		}
	}
	want := []string{"mount /before", "unit before", live.KindFlushed + " -", "mount /during", "unit during"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
