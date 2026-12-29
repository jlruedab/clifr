package pqstore

import (
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestMaintCPU(t *testing.T) {
	const ms = time.Millisecond
	for _, c := range []struct {
		name                   string
		thread, self, gc, want time.Duration
	}{
		{"no collection", 100 * ms, 150 * ms, 0, 100 * ms},
		{"collector on other threads", 460 * ms, 750 * ms, 210 * ms, 670 * ms},
		{"never above the process's CPU", 460 * ms, 750 * ms, 500 * ms, 750 * ms},
		{"clocks that disagree", 100 * ms, 90 * ms, 20 * ms, 100 * ms},
	} {
		if got := maintCPU(c.thread, c.self, c.gc); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

var meterSink []*[64]*int

// TestMaintMeter: a round that keeps the collector busy counts more than its
// own thread, and no more than the process used.
func TestMaintMeter(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
	defer func() { meterSink = nil }()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	self0, thread0 := cpuTime(unix.RUSAGE_SELF), cpuTime(unix.RUSAGE_THREAD)
	m := newMaintMeter()
	var got time.Duration
	for range 5 {
		meterSink = nil
		for range 200_000 { // pointers, so that marking them costs something
			meterSink = append(meterSink, new([64]*int))
		}
		runtime.GC()
		d := m.next()
		if d < 0 {
			t.Fatalf("a step of %v", d)
		}
		got += d
	}
	thread, self := cpuTime(unix.RUSAGE_THREAD)-thread0, cpuTime(unix.RUSAGE_SELF)-self0
	t.Logf("round %v, its thread %v, process %v", got, thread, self)
	if got <= thread {
		t.Errorf("round %v: nothing of the collector's beyond its thread's %v", got, thread)
	}
	if got > self {
		t.Errorf("round %v is more than the process used, %v", got, self)
	}
}
