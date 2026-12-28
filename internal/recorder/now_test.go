package recorder

import (
	"context"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"clifr/internal/duck"
	"clifr/internal/live"
)

// TestNow: a request gets a sample that is on disk when it returns, with
// what started after the last regular one; requests together or soon after
// share it; the regular samples go on.
func TestNow(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "old", 100, 0)
	dir := t.TempDir()
	r, err := New(Config{DataDir: dir, Interval: 2 * time.Second, FDInterval: time.Hour, ProcRoot: fp.root},
		NewLogger(log.New(io.Discard, "", 0), LevelInfo))
	must(t, err)
	r.cfg.Parquet.FlushInterval = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan bool, 100)
	r.afterSample = func() { first <- true }
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	<-first
	fp.set(20, "fresh", 200, 0)

	var wg sync.WaitGroup
	res := make([]live.Result, 5)
	for i := range res {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var err error
			if res[i], err = r.Now(ctx, live.Request{Files: i == 3}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	distinct := map[int64]bool{}
	for _, x := range res {
		if x.SampleMS == 0 || x.Refused != "" {
			t.Fatalf("%+v", x)
		}
		distinct[x.SampleMS] = true
	}
	if len(distinct) > 2 { // one, or one more for the files asked for later
		t.Errorf("5 requests together took %d samples", len(distinct))
	}
	if res[3].FilesMS != res[3].SampleMS {
		t.Errorf("files asked for: walked at %d, sample %d", res[3].FilesMS, res[3].SampleMS)
	}
	db, err := duck.Open(dir) // while clifrd runs: on disk already
	must(t, err)
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM processes p JOIN samples s ON s.ts = ? WHERE p.comm = 'fresh' AND p.first_seen <= s.ts`, res[0].SampleMS).Scan(&n)
	if n != 1 {
		rows, _ := db.Query(`SELECT 'proc', id, pid, start_time, first_seen, last_seen FROM processes UNION ALL SELECT 'sample', ts, 0, 0, 0, 0 FROM samples`)
		for rows.Next() {
			var k string
			var v [5]any
			rows.Scan(&k, &v[0], &v[1], &v[2], &v[3], &v[4])
			t.Log(k, v)
		}
		t.Log(res)
		t.Errorf("the new process at the requested sample: %d rows, want 1", n)
	}
	db.Close()
	again, err := r.Now(ctx, live.Request{Files: true})
	must(t, err)
	if !again.Shared || again.SampleMS != res[3].SampleMS && !distinct[again.SampleMS] {
		t.Errorf("a request soon after: %+v, want an earlier sample shared", again)
	}
	for len(first) > 0 {
		<-first
	}
	select {
	case <-first:
	case <-time.After(5 * time.Second):
		t.Error("no regular sample after the requests")
	}
	cancel()
	must(t, <-done)
	if _, err := r.Now(context.Background(), live.Request{Sockets: true}); err == nil {
		t.Error("a request after the stop was answered")
	}
}

// TestNowRefused: no sample during a flood, near the memory guard or when
// the data directory cannot be written; the answer names the last sample on
// disk, and is repeated without a new try.
func TestNowRefused(t *testing.T) {
	ask := func(r *Recorder) live.Result {
		c := nowCall{ans: make(chan live.Result, 1)}
		_, _, err := r.serveNow(c)
		must(t, err)
		return <-c.ans
	}
	fp := newFakeProc(t)
	fp.set(10, "a", 100, 0)
	r, dir := newTestRecorder(t, fp.root)
	defer r.db.Close()
	ok := ask(r)
	if ok.Refused != "" || ok.SampleMS == 0 {
		t.Fatalf("%+v", ok)
	}
	refused := func(name string) {
		t.Helper()
		r.nowLast.Store(nil)
		if res := ask(r); res.Refused == "" || res.SampleMS != ok.SampleMS {
			t.Errorf("%s: %+v, want refused with the sample %d", name, res, ok.SampleMS)
		}
		gen := r.gen
		if res := ask(r); res.Refused == "" || !res.Shared || r.gen != gen {
			t.Errorf("%s: asked again: %+v (%d samples)", name, res, r.gen-gen)
		}
	}
	r.flooding.Store(true)
	refused("flood")
	r.flooding.Store(false)
	r.cfg.MemoryGuard, r.heapNow = 384<<20, func() uint64 { return 300 << 20 }
	refused("memory")
	r.cfg.MemoryGuard = 0
	if os.Geteuid() != 0 { // root writes anyway
		chmod := func(m os.FileMode) {
			filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
				if err == nil && d.IsDir() {
					os.Chmod(p, m)
				}
				return nil
			})
		}
		chmod(0o500)
		refused("write")
		chmod(0o700)
	}
}

// A slow answer stands longer: asking in a loop costs a bounded share.
func TestNowHold(t *testing.T) {
	for d, want := range map[time.Duration]time.Duration{100 * time.Millisecond: 10 * time.Second,
		time.Second: 20 * time.Second, 10 * time.Second: time.Minute} {
		if got := holdFor(d); got != want {
			t.Errorf("holdFor(%s) = %s, want %s", d, got, want)
		}
	}
	at := time.UnixMilli(1790001000000)
	st := &nowState{res: live.Result{SampleMS: at.UnixMilli()}, sample: at.UnixMilli(), files: at.UnixMilli(), hold: 20 * time.Second}
	for _, c := range []struct {
		req   live.Request
		after time.Duration
		want  bool
	}{
		{live.Request{}, 19 * time.Second, true}, {live.Request{}, 20 * time.Second, false},
		{live.Request{Files: true}, time.Second, true}, {live.Request{Sockets: true}, time.Second, false},
		{live.Request{}, -time.Second, false}, // the clock was set back
	} {
		if _, ok := st.answer(c.req, at.Add(c.after)); ok != c.want {
			t.Errorf("%+v after %s: shared %v, want %v", c.req, c.after, ok, c.want)
		}
	}
}
