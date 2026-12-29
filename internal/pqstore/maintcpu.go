package pqstore

import (
	"runtime/metrics"
	"time"

	"golang.org/x/sys/unix"
)

// maintMeter measures the CPU of one maintenance round from the thread that
// runs it: that thread's own, and the garbage collection the round causes,
// which Go runs on other threads. Compaction allocates a lot; left out, its
// collections counted as sampling in the recorder's CPU guard, which then
// warned in the first minutes of an hour (a Raspberry Pi 4, 2026-12-28).
//
// Only the marking is counted: Go has no metric for the background sweeper,
// which cost about as much in a profile of a compaction (2026-12-29). So about
// half of what the thread's own CPU misses is still taken for sampling.
//
// Go does not say who caused a collection, so all of those during the round
// count as its own; a round lasts seconds.
type maintMeter struct {
	thread0, self0, gc0 time.Duration
	reported            time.Duration
}

func newMaintMeter() *maintMeter {
	return &maintMeter{thread0: cpuTime(unix.RUSAGE_THREAD), self0: cpuTime(unix.RUSAGE_SELF), gc0: gcWorkerCPU()}
}

// next is the round's CPU since the last call. Call it on the round's thread.
func (m *maintMeter) next() time.Duration {
	thread := cpuTime(unix.RUSAGE_THREAD) - m.thread0
	self := cpuTime(unix.RUSAGE_SELF) - m.self0
	total := maintCPU(thread, self, gcWorkerCPU()-m.gc0)
	d := max(total-m.reported, 0) // never taken back
	m.reported += d
	return d
}

// maintCPU is a round's CPU: its thread's, and the collector's as far as the
// process used CPU outside that thread (Go only estimates the collector's).
func maintCPU(thread, self, gc time.Duration) time.Duration {
	return thread + min(max(gc, 0), max(self-thread, 0))
}

func cpuTime(who int) time.Duration {
	var ru unix.Rusage
	if unix.Getrusage(who, &ru) != nil {
		return 0
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// gcWorkerCPU is the CPU of the collector's background workers so far, as of
// the last collection. The marking a goroutine does itself while it allocates
// (assists) is not in it: a thread's CPU time has that already.
func gcWorkerCPU() time.Duration {
	s := []metrics.Sample{{Name: "/cpu/classes/gc/mark/dedicated:cpu-seconds"}, {Name: "/cpu/classes/gc/mark/idle:cpu-seconds"}}
	metrics.Read(s)
	var sec float64
	for _, x := range s {
		if x.Value.Kind() == metrics.KindFloat64 {
			sec += x.Value.Float64()
		}
	}
	return time.Duration(sec * float64(time.Second))
}
