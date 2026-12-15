package pqstore

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clifr/internal/store"

	"github.com/parquet-go/parquet-go"
)

// TestFlushAllOrNothing: when one table's file cannot be written, no other
// table's file of that flush is in place and the buffers are kept; the next
// flush writes each once. Before, the tables written the first time were
// written again: duplicate rows.
func TestFlushAllOrNothing(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, Options{FlushInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	day := time.Now().UTC().Format("2006-01-02")
	// guard_events' day directory is a file: its write fails.
	blocker := filepath.Join(dir, Dir("guard_events"), day)
	os.MkdirAll(filepath.Dir(blocker), 0o750)
	os.WriteFile(blocker, nil, 0o640)
	s.Write(&store.Batch{Sample: store.Sample{TS: 1000}, Guard: []store.GuardEvent{{TS: 1000, Kind: "skip"}}})
	// The failure is not returned (it stopped clifrd): the rows wait.
	if err := s.Flush(); err != nil || s.writeErr == nil || s.retryAt.IsZero() {
		t.Fatalf("flush: %v, writeErr %v", err, s.writeErr)
	}
	if n := countFiles(dir, "samples"); n != 0 {
		t.Fatalf("%d samples files in place after a failed flush", n)
	}
	// No flush before the retry time, whatever the interval.
	s.opt.FlushInterval = 0
	s.Write(&store.Batch{Sample: store.Sample{TS: 2000}})
	if n := countFiles(dir, "samples"); n != 0 {
		t.Fatalf("flushed before the retry time")
	}
	os.Remove(blocker)
	if err := s.Flush(); err != nil || s.writeErr != nil {
		t.Fatal(err, s.writeErr)
	}
	if n, g := countFiles(dir, "samples"), countFiles(dir, "guard_events"); n != 1 || g != 1 {
		t.Errorf("after the retry: %d samples files, %d guard files; want 1 and 1", n, g)
	}
	samples, _ := filepath.Glob(filepath.Join(dir, Dir("samples"), "*", "*.parquet"))
	if n := rowsIn(t, samples[0]); n != 2 {
		t.Errorf("%d samples rows, want both", n)
	}
	guards, _ := filepath.Glob(filepath.Join(dir, Dir("guard_events"), "*", "*.parquet"))
	if kinds := guardKinds(t, guards[0]); kinds != "skip write_failed" {
		t.Errorf("guard events %q", kinds)
	}
	if s.guard[len(s.guard)-1].Kind != "write_ok" {
		t.Errorf("no write_ok for the next flush: %+v", s.guard)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*", "*", "*"+stageSuffix)); len(left) != 0 {
		t.Errorf("staged files left: %v", left)
	}
}

// TestCloseWriteFailed: rows still unwritten at the stop are an error.
func TestCloseWriteFailed(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, Options{FlushInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(dir, Dir("samples"), time.Now().UTC().Format("2006-01-02"))
	os.MkdirAll(filepath.Dir(blocker), 0o750)
	os.WriteFile(blocker, nil, 0o640)
	s.Write(&store.Batch{Sample: store.Sample{TS: 1000}})
	s.Flush()
	if err := s.Close(); err == nil || !strings.Contains(err.Error(), "could not be written at the stop") {
		t.Errorf("close: %v", err)
	}
}

func guardKinds(t *testing.T, path string) string {
	t.Helper()
	rows, err := parquet.ReadFile[guardRow](path)
	if err != nil {
		t.Fatal(err)
	}
	var k []string
	for _, r := range rows {
		k = append(k, r.Kind)
	}
	return strings.Join(k, " ")
}

func countFiles(dir, table string) int {
	m, _ := filepath.Glob(filepath.Join(dir, Dir(table), "*", "*.parquet"))
	return len(m)
}

// TestFreeOldestHour deletes every table's files of the oldest hour, never
// one of the newest diskFullKeep, and nothing while compaction runs.
func TestFreeOldestHour(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 14, 10, 30, 0, 0, time.UTC)
	put := func(table, day, name string) string {
		p := filepath.Join(dir, Dir(table), day, name)
		os.MkdirAll(filepath.Dir(p), 0o750)
		os.WriteFile(p, []byte("12345"), 0o640)
		return p
	}
	a := put("samples", "2026-11-14", "07.parquet")
	b := put("guard_events", "2026-11-14", "07-05.parquet")
	c := put("samples", "2026-11-14", "08.parquet")
	keep := put("samples", "2026-11-14", "09-55.parquet") // the previous hour: kept
	s.busy.Store(true)
	if h, _ := s.freeOldestHour(now); h != "" {
		t.Errorf("freed %s while compaction ran", h)
	}
	s.busy.Store(false)
	h, n := s.freeOldestHour(now)
	if h != "2026-11-14 07:00" || n != 10 || exists(a) || exists(b) || !exists(c) {
		t.Errorf("first: %q %d", h, n)
	}
	if h, _ := s.freeOldestHour(now); h != "2026-11-14 08:00" || exists(c) {
		t.Errorf("second: %q", h)
	}
	if h, _ := s.freeOldestHour(now); h != "" || !exists(keep) {
		t.Errorf("freed %q from the newest hours", h)
	}
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// TestFlushStageDeleted: an rm -rf between a flush's writes and its renames
// deletes the staged files (they cannot be protected) and day directories
// that held nothing else; the flush writes them again from its buffers, in
// place and in the integrity log. Before, the renames failed and the
// flush's rows were lost (2026-12-14, Debian 13 soak).
func TestFlushStageDeleted(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, Options{FlushInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var deleted []string
	beforeRename = func() {
		deleted, _ = filepath.Glob(filepath.Join(dir, "*", "*", "*"+stageSuffix))
		for _, p := range deleted {
			os.Remove(p)
			os.Remove(filepath.Dir(p)) // the day directory, when empty
		}
	}
	defer func() { beforeRename = nil }()
	b := &store.Batch{Sample: store.Sample{TS: 1000}}
	for i := range 5 {
		b.Guard = append(b.Guard, store.GuardEvent{TS: int64(1000 + i), Kind: "skip"})
	}
	s.Write(b)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if len(deleted) < 2 {
		t.Fatalf("the hook deleted %v", deleted)
	}
	for _, p := range deleted {
		final := strings.TrimSuffix(p, stageSuffix)
		if !exists(final) {
			t.Errorf("%s not in place", final)
		}
	}
	guards, _ := filepath.Glob(filepath.Join(dir, Dir("guard_events"), "*", "*.parquet"))
	if len(guards) != 1 || rowsIn(t, guards[0]) != 5 {
		t.Fatalf("guard files %v", guards)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*", "*", "*"+stageSuffix)); len(left) != 0 {
		t.Errorf("staged files left: %v", left)
	}
	if r := CheckIntegrity(dir); r.Unlogged != 0 || len(r.Damaged) != 0 || r.Logged != r.Files {
		t.Errorf("integrity: %+v", r)
	}
}

// TestHoldDropped: while flushes fail, the sample rows held may grow
// HoldBytes beyond what was held at the first failure; past that they are
// dropped (a guard event says so, the recorder is told), the ended
// processes are kept, and the rows of later samples are written once the
// writes work again.
func TestHoldDropped(t *testing.T) {
	dir := t.TempDir()
	var dropped int64
	s, err := Open(dir, Options{FlushInterval: time.Hour, HoldBytes: 64 << 10, Dropped: func(ms int64) { dropped = ms }})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	blocker := filepath.Join(dir, Dir("samples"), time.Now().UTC().Format("2006-01-02"))
	os.MkdirAll(filepath.Dir(blocker), 0o750)
	os.WriteFile(blocker, nil, 0o640)
	s.Write(&store.Batch{Sample: store.Sample{TS: 1000},
		ProcInserts: []store.ProcRow{{ID: 7, PID: 7, StartTime: 1, Comm: "ended", FirstSeen: 1000}},
		ProcCloses:  []store.Close{{ID: 7, LastSeen: 1000}}})
	s.Flush() // the first failure: what is held now is the base
	if s.holdBase < 0 || dropped != 0 {
		t.Fatalf("base %d, dropped %d", s.holdBase, dropped)
	}
	line := strings.Repeat("x", 1000)
	for i := range 40 { // 40 KB: below the limit
		s.Write(&store.Batch{Sample: store.Sample{TS: int64(2000 + i)}, Snapshots: []store.SnapshotRow{{TS: int64(2000 + i), Source: "s", Key: "k", Line: line}}})
	}
	s.Flush()
	if dropped != 0 || len(s.samples) != 41 {
		t.Fatalf("dropped below the limit: %d samples held", len(s.samples))
	}
	for i := range 40 { // 80 KB
		s.Write(&store.Batch{Sample: store.Sample{TS: int64(3000 + i)}, Snapshots: []store.SnapshotRow{{TS: int64(3000 + i), Source: "s", Key: "k", Line: line}}})
	}
	s.Flush()
	if dropped == 0 || len(s.samples) != 0 || len(s.snapshots) != 0 || s.procs.closed.len() != 1 {
		t.Fatalf("dropped %d: %d samples, %d snapshots, %d ended processes held", dropped, len(s.samples), len(s.snapshots), s.procs.closed.len())
	}
	if g := s.guard[len(s.guard)-1]; g.Kind != "write_failed" || !strings.Contains(g.Detail, "dropped the 161 sample rows") {
		t.Errorf("guard event %+v", g)
	}
	os.Remove(blocker)
	s.Write(&store.Batch{Sample: store.Sample{TS: 9000}})
	if err := s.Flush(); err != nil || s.writeErr != nil || s.holdBase != -1 {
		t.Fatal(err, s.writeErr, s.holdBase)
	}
	samples, _ := filepath.Glob(filepath.Join(dir, Dir("samples"), "*", "*.parquet"))
	procs, _ := filepath.Glob(filepath.Join(dir, Dir("processes"), "*", "*.parquet"))
	if len(samples) != 1 || rowsIn(t, samples[0]) != 1 || len(procs) != 1 || rowsIn(t, procs[0]) != 1 {
		t.Errorf("samples files %v, processes files %v", samples, procs)
	}
}
