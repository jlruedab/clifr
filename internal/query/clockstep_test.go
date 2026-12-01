package query

import (
	"testing"
	"time"

	"clifr/internal/duck"
	"clifr/internal/pqstore"
	"clifr/internal/store"
	"clifr/internal/testrec"
)

// TestClockStep: the clock was stepped 950 ms forward 40 s after clifrd
// started (the first NTP sync at boot). clifrd keeps the boot time it
// measured at start for process start times; sys_samples.boot_ms has the
// boot time on the clock at each sample. A moment after the step shows
// every start on the new clock, as ps run then would; life shows a start on
// the clock in force when the process started.
func TestClockStep(t *testing.T) {
	saved := time.Local
	defer func() { time.Local = saved }()
	time.Local = time.UTC
	boot := int64(1_790_000_000_300) // the run's boot time (meta boot_ms)
	run := int64(1_790_000_100)      // the run's start, in seconds
	base := run * 1000
	sys := func(ts, bootMS int64) store.SysSample {
		return store.SysSample{TS: ts, UptimeMS: ts - bootMS, BootMS: bootMS, MemTotal: 1000}
	}
	before := store.ProcRow{ID: run*1_000_000_000 + 1, PID: 10, StartTime: boot + 5_000, PPID: 1, Comm: "early",
		Cmdline: "early", FirstSeen: base, Source: "sample"}
	// Started at 50 s on the new clock: clifrd records boot + its ticks,
	// 950 ms early.
	after := store.ProcRow{ID: run*1_000_000_000 + 2, PID: 20, StartTime: base + 50_000 - 950, PPID: 1, Comm: "late",
		Cmdline: "late", FirstSeen: base + 50_000, Source: "sample"}
	db := testrec.Open(t, []string{"boot_ms", itoa(boot), "boot_time", itoa(boot / 1000), "boot_id", "b1"},
		&store.Batch{Sample: store.Sample{TS: base}, Sys: []store.SysSample{sys(base, boot)},
			ProcInserts: []store.ProcRow{before},
			ProcSamples: []store.ProcSample{{ProcID: before.ID, TS: base, State: "S", Threads: 1}}},
		&store.Batch{Sample: store.Sample{TS: base + 40_000}, Sys: []store.SysSample{sys(base+40_000, boot+950)},
			Guard: []store.GuardEvent{{TS: base + 40_000, Kind: "clock_step", Detail: "the clock moved +0.950 s"}}},
		&store.Batch{Sample: store.Sample{TS: base + 60_000}, Sys: []store.SysSample{sys(base+60_000, boot+950)},
			ProcInserts: []store.ProcRow{after},
			ProcSamples: []store.ProcSample{{ProcID: before.ID, TS: base + 60_000, State: "S", Threads: 1},
				{ProcID: after.ID, TS: base + 60_000, State: "S", Threads: 1}}})

	if got := StartShiftAt(db, base+20_000); got != 0 {
		t.Errorf("before the step: shift %d, want 0", got)
	}
	if got := StartShiftAt(db, base+60_000); got != 950 {
		t.Errorf("after the step: shift %d, want 950", got)
	}
	rows, _, err := PSAt(db, base+60_000)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		want := map[int]int64{10: boot + 5_000 + 950, 20: base + 50_000}[r.PID]
		if r.StartMS != want {
			t.Errorf("ps pid %d: start %d, want %d (on the clock after the step)", r.PID, r.StartMS, want)
		}
	}
	life, err := Life(db, base, base+60_000, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range life {
		// early started before the step: as recorded; late after it.
		want := map[int]int64{10: boot + 5_000, 20: base + 50_000}[r.PID]
		if r.Start != want {
			t.Errorf("life pid %d: start %d, want %d", r.PID, r.Start, want)
		}
	}
	a, err := AtopSysAt(db, base+60_000)
	if err != nil {
		t.Fatal(err)
	}
	if want := (boot + 950) / 1000; a.BTime != want {
		t.Errorf("atop btime %d, want %d", a.BTime, want)
	}
}

// TestStartShiftJitter: boot_ms moves a millisecond between samples (the
// clock and the boot clock are read one after the other) and stays about a
// second from the run's boot time (measured otherwise at start): no clock
// step, so the start times stay the same at every sample.
func TestStartShiftJitter(t *testing.T) {
	boot := int64(1_790_000_000_300)
	run := int64(1_790_000_100)
	base := run * 1000
	var batches []*store.Batch
	for i, d := range []int64{-1079, -1080, -1079, -1081} {
		ts := base + int64(i)*10_000
		batches = append(batches, &store.Batch{Sample: store.Sample{TS: ts},
			Sys: []store.SysSample{{TS: ts, UptimeMS: ts - boot - d, BootMS: boot + d, MemTotal: 1000}}})
	}
	db := testrec.Open(t, []string{"boot_ms", itoa(boot), "boot_time", itoa(boot / 1000), "boot_id", "b1"}, batches...)
	for i := range 4 {
		if got := StartShiftAt(db, base+int64(i)*10_000); got != -1079 {
			t.Errorf("sample %d: shift %d, want -1079 (the first sample's)", i, got)
		}
	}
}

// TestRebootNotAClockStep: a reboot between two samples moves boot_ms by the
// time between the boots (under a day here) while the boot clock starts
// again. That is not a clock step: the new boot's processes keep their
// recorded start times (2026-11-22, desktop: life and events had them 23 h
// late, after the next boot's samples, and listed them twice).
func TestRebootNotAClockStep(t *testing.T) {
	saved := time.Local
	defer func() { time.Local = saved }()
	time.Local = time.UTC
	boot1 := int64(1_790_000_000_000)
	run := int64(1_790_000_100)
	base := run * 1000
	boot2 := base + 5*3_600_000 // rebooted 5 h later
	sys := func(ts, bootMS int64) store.SysSample {
		return store.SysSample{TS: ts, UptimeMS: ts - bootMS, BootMS: bootMS, MemTotal: 1000}
	}
	p := store.ProcRow{ID: run*1_000_000_000 + 1, PID: 30, StartTime: boot2 + 30_000, PPID: 1, Comm: "new",
		Cmdline: "new", FirstSeen: boot2 + 60_000, Source: "sample"}
	db := testrec.Open(t, []string{"boot_ms", itoa(boot1), "boot_time", itoa(boot1 / 1000), "boot_id", "b1"},
		&store.Batch{Sample: store.Sample{TS: base}, Sys: []store.SysSample{sys(base, boot1)}},
		&store.Batch{Sample: store.Sample{TS: boot2 + 60_000}, Sys: []store.SysSample{sys(boot2+60_000, boot2)},
			ProcInserts: []store.ProcRow{p},
			ProcSamples: []store.ProcSample{{ProcID: p.ID, TS: boot2 + 60_000, State: "S", Threads: 1}}})
	if s := clockSteps(db); len(s) != 0 {
		t.Errorf("clock steps %v, want none", s)
	}
	life, err := Life(db, base, boot2+60_000, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(life) != 1 || life[0].Start != p.StartTime {
		t.Errorf("life %+v, want one row starting at %d", life, p.StartTime)
	}
}

// TestClockStepNextRun: the clock was stepped 950 ms forward after the
// boot's first run started; a second run started after the step measured
// the new boot time and recorded its processes' starts by it. A moment in
// the second run shows the first run's starts moved by the step and the
// second run's as recorded (2026-12-01, desktop: every start was moved
// again, a second early in atop -v and ps).
func TestClockStepNextRun(t *testing.T) {
	saved := time.Local
	defer func() { time.Local = saved }()
	time.Local = time.UTC
	dir := t.TempDir()
	boot := int64(1_790_000_000_300)
	base := int64(1_790_000_100_000)
	sys := func(ts, bootMS int64) store.SysSample {
		return store.SysSample{TS: ts, UptimeMS: ts - bootMS, BootMS: bootMS, MemTotal: 1000}
	}
	run := func(runBoot int64, batches func(idBase int64) []*store.Batch) {
		s, err := pqstore.Open(dir, pqstore.Options{FlushInterval: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range map[string]string{"boot_id": "b1", "boot_ms": itoa(runBoot), "boot_time": itoa(runBoot / 1000)} {
			s.SetMeta(k, v)
		}
		idBase, _ := s.MaxID("processes")
		for _, b := range batches(idBase) {
			if err := s.Write(b); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	var oldID, newID int64
	run(boot, func(idBase int64) []*store.Batch {
		oldID = idBase + 1
		p := store.ProcRow{ID: oldID, PID: 10, StartTime: boot + 5_000, PPID: 1, Comm: "early", Cmdline: "early",
			FirstSeen: base, Source: "sample"}
		return []*store.Batch{
			{Sample: store.Sample{TS: base}, Sys: []store.SysSample{sys(base, boot)}, ProcInserts: []store.ProcRow{p},
				ProcSamples: []store.ProcSample{{ProcID: oldID, TS: base, State: "S", Threads: 1}}},
			{Sample: store.Sample{TS: base + 40_000}, Sys: []store.SysSample{sys(base+40_000, boot+950)},
				Guard: []store.GuardEvent{{TS: base + 40_000, Kind: "clock_step", Detail: "the clock moved +0.950 s"}}},
		}
	})
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second))) // runs are named by their start second
	run(boot+950, func(idBase int64) []*store.Batch {
		newID = idBase + 1
		// The same process again, now recorded by the new boot time.
		p := store.ProcRow{ID: newID, PID: 10, StartTime: boot + 950 + 5_000, PPID: 1, Comm: "early", Cmdline: "early",
			FirstSeen: base + 60_000, Source: "sample"}
		return []*store.Batch{{Sample: store.Sample{TS: base + 60_000}, Sys: []store.SysSample{sys(base+60_000, boot+950)},
			ProcInserts: []store.ProcRow{p},
			ProcSamples: []store.ProcSample{{ProcID: newID, TS: base + 60_000, State: "S", Threads: 1}}}}
	})
	db, err := duck.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// testrec-style meta times are "now": ask about a moment after them.
	at := time.Now().Add(time.Hour).UnixMilli()
	sh := StartShiftsAt(db, at)
	if got := sh.Of(oldID); got != 950 {
		t.Errorf("the first run's rows: shift %d, want 950", got)
	}
	if got := sh.Of(newID); got != 0 {
		t.Errorf("the second run's rows: shift %d, want 0", got)
	}
	rows, _, err := PSAt(db, base+60_000)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].StartMS != boot+950+5_000 {
		t.Errorf("ps %+v, want pid 10 starting at %d", rows, boot+950+5_000)
	}
}
