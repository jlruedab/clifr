package pqstore

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"clifr/internal/store"
)

// fakeFlags replaces the ioctls by a map of inodes to flags.
func fakeFlags(t *testing.T, fail error) map[uint64]uint32 {
	t.Helper()
	m := map[uint64]uint32{}
	ino := func(fd int) uint64 {
		var st unix.Stat_t
		unix.Fstat(fd, &st)
		return st.Ino
	}
	g, s := getFileFlags, setFileFlags
	getFileFlags = func(fd int) (uint32, error) { return m[ino(fd)], nil }
	setFileFlags = func(fd int, v uint32) error {
		if fail != nil {
			return fail
		}
		m[ino(fd)] = v
		return nil
	}
	t.Cleanup(func() { getFileFlags, setFileFlags = g, s })
	return m
}

func flagsOf(t *testing.T, p string) uint32 {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	v, err := getFileFlags(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	return v & (flagImmutable | flagAppend)
}

func protBatch(ts int64) *store.Batch {
	return &store.Batch{Sample: store.Sample{TS: ts}, ProcInserts: []store.ProcRow{{ID: ts, StartTime: ts, PID: int(ts%1000) + 1, FirstSeen: ts}}}
}

// checkProtected: every data file immutable, every log append-only, or (on
// false) none.
func checkProtected(t *testing.T, dir string, on bool) (files int) {
	t.Helper()
	eachProtected(dir, func(p string, want uint32) {
		files++
		if !on {
			want = 0
		}
		if got := flagsOf(t, p); got != want {
			t.Errorf("%s: flags %#x, want %#x", p, got, want)
		}
	})
	if files < 3 {
		t.Errorf("only %d files", files)
	}
	return files
}

// TestProtect: files written with Protect get the flag, as those from
// before do at the next start; without it they all lose it.
func TestProtect(t *testing.T) {
	fakeFlags(t, nil)
	dir := t.TempDir()
	run := func(protect bool) {
		s, err := Open(dir, Options{Protect: protect, Logf: t.Logf})
		if err != nil {
			t.Fatal(err)
		}
		s.Write(&store.Batch{Sample: store.Sample{TS: time.Now().UnixMilli()}})
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	run(false)
	checkProtected(t, dir, false)
	run(true)
	checkProtected(t, dir, true)
	if tmp, _ := filepath.Glob(filepath.Join(dir, ".protect-*")); len(tmp) != 0 {
		t.Errorf("left behind: %v", tmp)
	}
	n, files, err := Unprotect(dir)
	if err != nil || n != files || n == 0 {
		t.Errorf("unprotect: %d of %d, %v", n, files, err)
	}
	checkProtected(t, dir, false)
	run(true)
	run(false) // turned off in the configuration
	checkProtected(t, dir, false)
}

// TestProtectUnsupported: one message, and the recording goes on.
func TestProtectUnsupported(t *testing.T) {
	for _, c := range []struct {
		err  error
		hint string
	}{{syscall.EPERM, "CAP_LINUX_IMMUTABLE"}, {syscall.EOPNOTSUPP, "file system"}} {
		fakeFlags(t, c.err)
		var logs []string
		s, err := Open(t.TempDir(), Options{Protect: true, Logf: func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }})
		if err != nil {
			t.Fatal(err)
		}
		s.Write(&store.Batch{Sample: store.Sample{TS: time.Now().UnixMilli()}})
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if len(logs) != 1 || !strings.Contains(logs[0], c.hint) {
			t.Errorf("%v: logged %q", c.err, logs)
		}
	}
}

// TestProtectReal (root, on a file system with immutable files): rm -rf
// leaves the recording, while the store still replaces, compacts and
// expires its files and seals its log.
func TestProtectReal(t *testing.T) {
	dir := t.TempDir()
	if err := CanProtect(dir); err != nil {
		t.Skipf("no immutable files here: %v", err)
	}
	t.Cleanup(func() { Unprotect(dir) }) // before TempDir's removal
	if _, _, err := SealSetup(dir, false); err != nil {
		t.Fatal(err)
	}
	opt := Options{Protect: true, Retention: 24 * time.Hour, Logf: func(f string, a ...any) { t.Errorf("logged: "+f, a...) },
		Infof: t.Logf}
	s, err := Open(dir, opt)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 4 { // the open file is replaced three times
		if err := s.Write(protBatch(time.Now().UnixMilli() + int64(i))); err != nil {
			t.Fatal(err)
		}
		if err := s.Flush(); err != nil {
			t.Fatal(err)
		}
		s.wg.Wait()
	}
	before := checkProtected(t, dir, true)
	out, err := exec.Command("rm", "-rf", dir).CombinedOutput()
	if err == nil {
		t.Errorf("rm -rf succeeded:\n%s", out)
	}
	if n := checkProtected(t, dir, true); n != before {
		t.Errorf("%d of %d files left after rm -rf", n, before)
	}
	if r := CheckIntegrity(dir); len(r.Damaged) > 0 || r.Files == 0 {
		t.Errorf("after rm -rf: %+v", r.Damaged)
	}
	// Still recording, then compacting and expiring what it protected.
	if err := s.Write(protBatch(time.Now().UnixMilli() + 10)); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	s.wg.Wait()
	parts := len(s.listHours())
	if err := s.compact(time.Now().UTC().Truncate(time.Hour).Add(time.Hour), func() {}); err != nil {
		t.Errorf("compact: %v", err)
	}
	hours := s.listHours()
	if len(hours) >= parts {
		t.Errorf("compaction left %d of %d files", len(hours), parts)
	}
	checkProtected(t, dir, true)
	if err := s.expire(time.Now().Add(72 * time.Hour)); err != nil {
		t.Errorf("expire: %v", err)
	}
	if h := s.listHours(); len(h) != 0 {
		t.Errorf("expire left %d files", len(h))
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "x")
	os.WriteFile(p, nil, 0o600)
	changeFlags(p, flagImmutable, 0)
	if err := os.Remove(p); !errors.Is(err, syscall.EPERM) {
		t.Errorf("an immutable file was removed: %v", err)
	}
	if err := removeFile(p); err != nil {
		t.Error(err)
	}
}

// TestProtectNotClearable: protected files and no capability to clear them.
// Open refuses and changes nothing; a store that is already open neither
// merges them nor repeats a merge whose parts stayed.
func TestProtectNotClearable(t *testing.T) {
	dir := t.TempDir()
	var denied error // what setting a flag returns
	fakeFlags(t, nil)
	set := setFileFlags
	setFileFlags = func(fd int, v uint32) error {
		if denied != nil {
			return denied
		}
		return set(fd, v)
	}
	s, err := Open(dir, Options{Protect: true, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	hour := time.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour)
	day := filepath.Join(dir, Dir("guard_events"), hour.Format("2006-01-02"))
	part := func(i int) string { return filepath.Join(day, fmt.Sprintf("%02d-%02d.parquet", hour.Hour(), i*5)) }
	for i := range 3 {
		if err := writeFile(part(i), guardRows(10, hour.UnixMilli())); err != nil {
			t.Fatal(err)
		}
		s.protect.set(part(i), flagImmutable)
	}
	names := func() string {
		var out []string
		filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error { out = append(out, p); return nil })
		return strings.Join(out, " ")
	}
	before := names()
	current := time.Now().UTC().Truncate(time.Hour)

	denied = syscall.EPERM
	for range 2 {
		if err := s.compact(current, func() {}); !errors.Is(err, syscall.EPERM) {
			t.Errorf("compact: %v", err)
		}
	}
	for _, on := range []bool{true, false} {
		if _, err := Open(dir, Options{Protect: on, Logf: t.Logf}); err == nil || !strings.Contains(err.Error(), "CAP_LINUX_IMMUTABLE") {
			t.Errorf("Open (protect %v): %v", on, err)
		}
	}
	if now := names(); now != before {
		t.Errorf("files changed:\n%s\n%s", before, now)
	}
	denied = syscall.EOPNOTSUPP // not a matter of capabilities: no refusal
	if err := checkClearable(dir); err != nil {
		t.Errorf("checkClearable: %v", err)
	}

	denied = nil
	if err := s.compact(current, func() {}); err != nil {
		t.Errorf("compact: %v", err)
	}
	out := filepath.Join(day, fmt.Sprintf("%02d.parquet", hour.Hour()))
	if n := rowsIn(t, out); n != 30 {
		t.Errorf("merged %d rows, want 30", n)
	}
	if left, _ := os.ReadDir(day); len(left) != 1 {
		t.Errorf("%d files left, want 1", len(left))
	}

	// A merged part that stayed behind is deleted later, not merged again.
	if err := writeFile(part(0), guardRows(10, hour.UnixMilli())); err != nil {
		t.Fatal(err)
	}
	s.merged = map[string]bool{part(0): true}
	if err := s.compact(current, func() {}); err != nil {
		t.Errorf("compact: %v", err)
	}
	if n := rowsIn(t, out); n != 30 || len(s.merged) != 0 || fileExists(part(0)) {
		t.Errorf("%d rows, merged %v, part there %v", n, s.merged, fileExists(part(0)))
	}
	s.Close()
}
