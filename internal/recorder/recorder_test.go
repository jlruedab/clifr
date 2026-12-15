package recorder

import (
	"context"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"clifr/internal/duck"
	"clifr/internal/pqstore"
	"clifr/internal/procfs"
	"clifr/internal/query"
	"clifr/internal/store"
)

// Every entity table's ids start at the run's base (run start × 1e9), so
// they never repeat across runs: fds_held was left out until 2026-11-07, its
// ids began at 1 in every run, and lsof of a recording with several runs
// lost most open files.
func TestIDsSeededPerRun(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	for _, tbl := range pqstore.EntityTables {
		if r.ids[tbl] < 1_000_000_000 {
			t.Errorf("%s: ids start at %d, not at the run's base", tbl, r.ids[tbl])
		}
	}
	if id := r.nextID("fds_held"); id <= 1_000_000_000 {
		t.Errorf("first fds_held id %d", id)
	}
}

// fakeProc is a writable proc-root for driving the recorder in tests.
type fakeProc struct {
	t    *testing.T
	root string
}

func newFakeProc(t *testing.T) *fakeProc {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "stat"), []byte("cpu 0\nbtime 1790000000\n"), 0o644)
	os.WriteFile(filepath.Join(root, "meminfo"), []byte("MemTotal: 1000000 kB\n"), 0o644)
	return &fakeProc{t: t, root: root}
}

// set writes (or rewrites) a process with the given start ticks and CPU ticks.
func (f *fakeProc) set(pid int, comm string, startTicks, cpu int) {
	dir := filepath.Join(f.root, fmt.Sprint(pid))
	os.MkdirAll(dir, 0o755)
	stat := fmt.Sprintf("%d (%s) S 1 %d %d 0 -1 0 0 0 0 0 %d 0 0 0 20 0 1 0 %d 4096000 100 0\n",
		pid, comm, pid, pid, cpu, startTicks)
	os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644)
	os.WriteFile(filepath.Join(dir, "statm"), []byte("1000 100 0 0 0 0 0\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "status"), []byte("Uid:\t0\t0\t0\t0\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "cmdline"), []byte("/bin/"+comm+"\x00-x\x00"), 0o644)
}

func (f *fakeProc) remove(pid int) { os.RemoveAll(filepath.Join(f.root, fmt.Sprint(pid))) }

func newTestRecorder(t *testing.T, root string) (*Recorder, string) {
	dataDir := t.TempDir()
	r, err := New(Config{DataDir: dataDir, Interval: time.Second, FDInterval: time.Minute, ProcRoot: root},
		NewLogger(log.New(io.Discard, "", 0), LevelInfo))
	if err != nil {
		t.Fatal(err)
	}
	return r, dataDir
}

func TestIntervalLifecycle(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "alpha", 100, 5)
	fp.set(20, "beta", 200, 0)
	r, dataDir := newTestRecorder(t, fp.root)

	t1 := time.UnixMilli(1790001000000)
	t2 := t1.Add(30 * time.Second)
	t3 := t2.Add(30 * time.Second)
	must(t, r.sample(t1, true))

	fp.set(10, "alpha", 100, 9) // CPU changed -> new proc_samples row
	fp.remove(20)               // beta exits
	fp.set(30, "gamma", 300, 0) // gamma starts
	must(t, r.sample(t2, false))

	// Same pid 30 but a different start time is a different process (pid reuse).
	fp.set(30, "delta", 400, 0)
	must(t, r.sample(t3, false))
	must(t, r.shutdown())
	r.db.Close()

	db, err := duck.Open(dataDir)
	must(t, err)
	defer db.Close()

	type row struct {
		comm             string
		first, last, end int64
	}
	got := map[string]row{}
	rows, err := db.Query(`SELECT comm, first_seen, COALESCE(last_seen,-1), COALESCE(ended,-1) FROM processes`)
	must(t, err)
	for rows.Next() {
		var x row
		rows.Scan(&x.comm, &x.first, &x.last, &x.end)
		got[x.comm] = x
	}
	rows.Close()
	ms := func(t time.Time) int64 { return t.UnixMilli() }
	want := map[string]row{
		"alpha": {"alpha", ms(t1), ms(t3), -1},
		"beta":  {"beta", ms(t1), ms(t1), -1}, // no exit event: ended unknown
		"gamma": {"gamma", ms(t2), ms(t2), -1},
		"delta": {"delta", ms(t3), ms(t3), -1},
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: got %+v want %+v", k, got[k], w)
		}
	}
	var nsamp int
	db.QueryRow(`SELECT COUNT(*) FROM proc_samples`).Scan(&nsamp)
	// alpha 2 (changed once), beta 1, gamma 1, delta 1; unchanged samples add nothing.
	if nsamp != 5 {
		t.Errorf("proc_samples rows = %d, want 5", nsamp)
	}

	// Reconstruction between samples uses the latest sample at or before t.
	ps, s, err := query.PSAt(db, ms(t2)+10_000)
	must(t, err)
	if s != ms(t2) || len(ps) != 2 || ps[0].PID != 10 || ps[1].Command != "/bin/gamma -x" {
		t.Errorf("ps at t2+10s: sample %d rows %+v", s, ps)
	}
	if ps[0].Time != "0:00" || ps[0].VSZ != 4000 || ps[0].RSS != 400 || ps[0].Mem != "0.0" {
		t.Errorf("alpha values: %+v", ps[0])
	}
	ps, _, _ = query.PSAt(db, ms(t1))
	if len(ps) != 2 || ps[1].PID != 20 {
		t.Errorf("ps at t1: %+v", ps)
	}
}

func TestRecoverAfterCrash(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "alpha", 100, 5)
	r, dataDir := newTestRecorder(t, fp.root)
	t1 := time.UnixMilli(1790001000000)
	must(t, r.sample(t1, true))
	must(t, r.sample(t1.Add(time.Minute), false))
	r.db.Close() // no shutdown: simulates a crash
	// A run is named by its start second (the unit restarts after 30 s).
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))

	r2, _ := New(Config{DataDir: dataDir, Interval: time.Second, FDInterval: time.Minute, ProcRoot: fp.root},
		NewLogger(log.New(io.Discard, "", 0), LevelInfo))
	if r2.ids["processes"] <= r.ids["processes"] {
		t.Errorf("ids of the new run (from %d) do not follow the old run's (%d)", r2.ids["processes"], r.ids["processes"])
	}
	r2.db.Close()
	db, err := duck.Open(dataDir)
	must(t, err)
	defer db.Close()
	var last int64
	db.QueryRow(`SELECT last_seen FROM processes WHERE pid = 10`).Scan(&last)
	if last != t1.Add(time.Minute).UnixMilli() {
		t.Errorf("recovered last_seen = %d", last)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// setTCP writes <root>/net/tcp with one line per socket: "LADDR:PORT RADDR:PORT ST INODE" in /proc hex form.
func (f *fakeProc) setTCP(lines ...string) {
	os.MkdirAll(filepath.Join(f.root, "net"), 0o755)
	s := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	for i, l := range lines {
		var la, ra, st, ino string
		fmt.Sscan(l, &la, &ra, &st, &ino)
		s += fmt.Sprintf("%4d: %s %s %s 00000000:00000000 00:00000000 00000000     0        0 %s 1\n", i, la, ra, st, ino)
	}
	os.WriteFile(filepath.Join(f.root, "net", "tcp"), []byte(s), 0o644)
}

func (f *fakeProc) setFD(pid, fd int, target string) {
	dir := filepath.Join(f.root, fmt.Sprint(pid), "fd")
	os.MkdirAll(dir, 0o755)
	p := filepath.Join(dir, fmt.Sprint(fd))
	os.Remove(p)
	if target != "" {
		os.Symlink(target, p)
	}
}

func TestSocketOwnership(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "server", 100, 0)
	fp.set(20, "client", 200, 0)
	fp.setTCP("0100007F:1E61 00000000:0000 0A 500") // 127.0.0.1:7777 LISTEN
	fp.setFD(10, 3, "socket:[500]")
	fp.setFD(10, 4, "/var/log/x")
	r, dataDir := newTestRecorder(t, fp.root)

	t1 := time.UnixMilli(1790001000000)
	t2, t3, t4 := t1.Add(30*time.Second), t1.Add(60*time.Second), t1.Add(90*time.Second)
	must(t, r.sample(t1, true)) // full walk: server owns 500

	// Client connects; the server accepts. Server is a known owner so the
	// partial walk finds the accepted socket; the client was never seen
	// owning sockets, so its socket stays unattributed until a full walk.
	fp.setTCP("0100007F:1E61 00000000:0000 0A 500",
		"0100007F:1E61 0100007F:C350 01 501", // server side 7777 -> 50000
		"0100007F:C350 0100007F:1E61 01 502") // client side 50000 -> 7777
	fp.setFD(10, 5, "socket:[501]")
	fp.setFD(20, 3, "socket:[502]")
	must(t, r.sample(t2, false))
	if len(r.owners) != 2 {
		t.Fatalf("after partial walk: %d owners, want 2 (listener + accepted)", len(r.owners))
	}
	must(t, r.sample(t3, true)) // full walk finds the client; owner backfilled to t2
	// Server closes the accepted socket's fd while the socket lingers.
	fp.setFD(10, 5, "")
	must(t, r.sample(t4, false))
	must(t, r.shutdown())
	r.db.Close()

	db, err := duck.Open(dataDir)
	must(t, err)
	defer db.Close()
	ms := func(t time.Time) int64 { return t.UnixMilli() }
	type own struct{ first, last int64 }
	got := map[string]own{}
	rows, _ := db.Query(`SELECT p.comm, s.inode, o.first_seen, o.last_seen FROM sock_owners o
		JOIN processes p ON p.id = o.proc_id JOIN sockets s ON s.id = o.sock_id`)
	for rows.Next() {
		var comm string
		var ino int64
		var o own
		rows.Scan(&comm, &ino, &o.first, &o.last)
		got[fmt.Sprint(comm, ino)] = o
	}
	rows.Close()
	want := map[string]own{
		"server500": {ms(t1), ms(t4)},
		"server501": {ms(t2), ms(t3)}, // fd closed before t4
		"client502": {ms(t2), ms(t4)}, // backfilled to the socket's first_seen
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: got %+v want %+v", k, got[k], w)
		}
	}

	ss, err := query.SocketsAt(db, ms(t2), "tcp", query.SockFilter{})
	must(t, err)
	if len(ss) != 3 || ss[0].State != "LISTEN" || len(ss[0].Owners) != 1 || ss[0].Owners[0].Comm != "server" {
		t.Fatalf("ss at t2: %+v", ss)
	}
	f, _ := query.ParseSockFilter([]string{"dport", "=", ":7777"})
	ss, _ = query.SocketsAt(db, ms(t3), "tcp", f)
	if len(ss) != 1 || ss[0].Owners[0].Comm != "client" {
		t.Errorf("filtered ss at t3: %+v", ss)
	}
	groups, err := query.SocketsInRange(db, ms(t1), ms(t4), "tcp", query.SockFilter{})
	must(t, err)
	if len(groups) != 2 || groups[0].Process != "server,pid=10" || groups[0].Conns != 2 || groups[0].Peak != 2 {
		t.Errorf("groups: %+v", groups)
	}
}

func TestClassifyFD(t *testing.T) {
	names := sockNames{unix: map[uint64]string{7: "/run/x type=STREAM (LISTEN)"}, netlink: map[uint64]string{8: "ROUTE"},
		packet: map[uint64]string{12: "ARP type=SOCK_DGRAM"}, raw6: map[uint64]string{18: "00:003A->00:0000 st=07"}}
	reg := &procfs.FDStat{Mode: unix.S_IFREG}
	untyped := &procfs.FDStat{} // a dma-buf: no S_IFMT bits
	fifo := &procfs.FDStat{Mode: unix.S_IFIFO}
	cases := []struct {
		fd              procfs.FD
		flags           uint64
		st              *procfs.FDStat
		typ, mode, name string
	}{
		{procfs.FD{Num: 3, Target: "socket:[7]"}, 2, nil, "unix", "u", "/run/x type=STREAM (LISTEN)"},
		{procfs.FD{Num: 4, Target: "socket:[8]"}, 2, nil, "netlink", "u", "ROUTE"},
		{procfs.FD{Num: 5, Target: "pipe:[99]"}, 0, fifo, "FIFO", "r", "pipe"},
		{procfs.FD{Num: 6, Target: "anon_inode:[eventpoll]"}, 2, nil, "a_inode", "u", "[eventpoll]"},
		{procfs.FD{Num: 7, Target: "anon_inode:inotify"}, 0, nil, "a_inode", "r", "inotify"},
		{procfs.FD{Num: 8, Target: "/run/initctl"}, 2, fifo, "FIFO", "u", ""},
		{procfs.FD{Num: 9, Target: "/var/log/x.log (deleted)"}, 1, reg, "REG", "w", ""},
		{procfs.FD{Num: 10, Target: "/usr/lib/x"}, 0o10000000, reg, "REG", "u", ""}, // O_PATH
		{procfs.FD{Num: 11, Target: "/etc"}, 0o200000, nil, "DIR", "r", ""},         // no statx: O_DIRECTORY
		{procfs.FD{Num: procfs.FDCwd, Target: "/"}, 0, nil, "DIR", "", ""},
		// As lsof 4.99 prints them (2026-12-01, desktop): a packet socket, a
		// dma-buf, namespace files.
		{procfs.FD{Num: 12, Target: "socket:[12]"}, 2, nil, "pack", "u", "ARP type=SOCK_DGRAM"},
		{procfs.FD{Num: 13, Target: "/dmabuf:"}, 2, untyped, "0000", "u", ""},
		{procfs.FD{Num: 14, Target: "mnt:[4026533094]"}, 0, reg, "REG", "r", "mnt"},
		{procfs.FD{Num: 15, Target: "net:[4026531840]"}, 0, reg, "REG", "r", "net"},
		{procfs.FD{Num: 16, Target: "/srv/a:[1]"}, 0, reg, "REG", "r", ""}, // a path, not a namespace
		{procfs.FD{Num: 17, Target: "net:[4026531840]"}, 0, nil, "unknown", "r", ""},
		{procfs.FD{Num: 18, Target: "socket:[18]"}, 2, nil, "raw6", "u", "00:003A->00:0000 st=07"},
	}
	for _, c := range cases {
		typ, mode, name := classifyFD(c.fd, c.flags, true, c.st, names)
		if typ != c.typ || mode != c.mode || name != c.name {
			t.Errorf("%v: got %s %s %q, want %s %s %q", c.fd, typ, mode, name, c.typ, c.mode, c.name)
		}
	}
}

func TestOpenFiles(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "app", 100, 0)
	fp.setTCP()
	fp.setFD(10, 3, "/var/log/app.log")
	fp.setFD(10, 4, "/tmp/scratch")
	r, dataDir := newTestRecorder(t, fp.root)
	r.cfg.FDMode = "all" // v1: every fd in open_files
	t1 := time.UnixMilli(1790001000000)
	t2, t3, t4 := t1.Add(30*time.Second), t1.Add(60*time.Second), t1.Add(90*time.Second)
	must(t, r.sample(t1, true))
	fp.setFD(10, 4, "/tmp/scratch (deleted)") // unlinked while open: new row, marked deleted
	fp.setFD(10, 3, "")                       // closed, but only noticed at the next full walk
	must(t, r.sample(t2, false))
	must(t, r.sample(t3, true))
	fp.remove(10)
	must(t, r.sample(t4, false))
	r.db.Close()

	db, err := duck.Open(dataDir)
	must(t, err)
	defer db.Close()
	type f struct {
		first, last int64
		deleted     int
	}
	got := map[string]f{}
	rows, _ := db.Query(`SELECT target, first_seen, last_seen, deleted FROM open_files WHERE fd >= 0`)
	for rows.Next() {
		var tg string
		var x f
		rows.Scan(&tg, &x.first, &x.last, &x.deleted)
		got[tg] = x
	}
	rows.Close()
	ms := func(t time.Time) int64 { return t.UnixMilli() }
	want := map[string]f{
		"/var/log/app.log":       {ms(t1), ms(t1), 0},
		"/tmp/scratch":           {ms(t1), ms(t1), 0},
		"/tmp/scratch (deleted)": {ms(t3), ms(t3), 1}, // closed when the process ended
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: got %+v want %+v", k, got[k], w)
		}
	}
	// lsof between fd walks uses the last full walk.
	ls, _, sfd, err := query.LsofAt(db, ms(t2)+1000, query.LsofOptions{})
	must(t, err)
	if sfd != ms(t1) {
		t.Errorf("fd snapshot = %d, want t1", sfd)
	}
	var names []string
	for _, x := range ls {
		if x.FD == "3" || x.FD == "4" {
			names = append(names, x.Name)
		}
	}
	if len(names) != 2 {
		t.Errorf("lsof at t2: %v", names)
	}
}

func TestEvents(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "daemon", 100, 0)
	r, dataDir := newTestRecorder(t, fp.root)
	r.events = newEventQueue()
	t1 := time.UnixMilli(1790001000000)
	t2 := t1.Add(30 * time.Second)
	must(t, r.sample(t1, true))

	boot := int64(1790000000000)
	short := procKey{pid: 50, start: boot + 1005*1000} // started at t1+5s, gone before t2
	adopted := procKey{pid: 60, start: boot + 1010*1000}
	daemonKey := procKey{pid: 10, start: boot + 1000}
	ev := func(k evKind, key procKey, ts int64, cmd string) procEvent {
		return procEvent{kind: k, pid: key.pid, ts: ts, haveStat: true, key: key,
			attrs: store.ProcUpdate{PPID: 10, Comm: "x", Cmdline: cmd, Source: srcCNProc}}
	}
	r.events.list = []procEvent{
		ev(evFork, short, short.start, "/bin/daemon"),
		ev(evExec, short, short.start+2, "/bin/hook --run"),
		ev(evExit, short, short.start+340, ""),
		ev(evFork, adopted, adopted.start, "/bin/worker"),
		ev(evExit, daemonKey, t1.UnixMilli()+20_000, ""),
	}
	fp.set(60, "worker", 1010*100, 0) // still alive at t2
	fp.remove(10)                     // daemon exited (event above)
	must(t, r.sample(t2, false))
	must(t, r.shutdown())
	r.db.Close()

	db, err := duck.Open(dataDir)
	must(t, err)
	defer db.Close()
	type row struct {
		cmd, src         string
		first, last, end int64
	}
	got := map[int]row{}
	rows, _ := db.Query(`SELECT pid, cmdline, source, first_seen, last_seen, COALESCE(ended, -1) FROM processes`)
	for rows.Next() {
		var pid int
		var x row
		rows.Scan(&pid, &x.cmd, &x.src, &x.first, &x.last, &x.end)
		got[pid] = x
	}
	rows.Close()
	want := map[int]row{
		50: {"/bin/hook --run", srcCNProc, short.start, short.start + 340, short.start + 340},
		60: {"/bin/worker -x", "sample", adopted.start, t2.UnixMilli(), -1},
		10: {"/bin/daemon -x", "sample", t1.UnixMilli(), t1.UnixMilli(), t1.UnixMilli() + 20_000},
	}
	for pid, w := range want {
		if got[pid] != w {
			t.Errorf("pid %d: got %+v want %+v", pid, got[pid], w)
		}
	}
	// ps at t1+5.2s: the daemon (exits at t1+20s) and the short process (t1+5s..t1+5.34s).
	ps, _, err := query.PSAt(db, t1.UnixMilli()+5200)
	must(t, err)
	if len(ps) != 2 || ps[1].PID != 50 || ps[1].Stat != "-" {
		t.Errorf("ps at t1+5.2s: %+v", ps)
	}
	// ps at t1+25s: daemon exited at t1+20s per its exit event; worker started at t1+10s.
	ps, _, _ = query.PSAt(db, t1.UnixMilli()+25000)
	if len(ps) != 1 || ps[0].PID != 60 {
		t.Errorf("ps at t1+25s: %+v", ps)
	}
	life, err := query.Life(db, 0, t2.UnixMilli(), regexp.MustCompile("hook"))
	must(t, err)
	if len(life) != 1 || life[0].Duration != 340 || life[0].EndKind != "exact" {
		t.Errorf("life: %+v", life)
	}
}

func TestForkCmdlineFromParent(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "daemon", 100, 0)
	r, dataDir := newTestRecorder(t, fp.root)
	r.events = newEventQueue()
	t1 := time.UnixMilli(1790001000000)
	t2 := t1.Add(30 * time.Second)
	must(t, r.sample(t1, true))
	fp.set(90, "other", 100, 0) // not sampled yet: read from /proc at its child's fork

	boot := int64(1790000000000)
	key := func(pid int) procKey { return procKey{pid: pid, start: boot + 1005*1000 + int64(pid)} }
	fork := func(pid, ppid int) procEvent {
		k := key(pid)
		return procEvent{kind: evFork, pid: pid, ts: k.start, haveStat: true, key: k, parentCmd: true,
			attrs: store.ProcUpdate{PPID: ppid, Comm: "x", Source: srcEBPF}}
	}
	exec := func(pid int, cmd string) procEvent {
		e := fork(pid, 0)
		e.kind, e.parentCmd, e.ts, e.attrs.Cmdline = evExec, false, e.ts+1, cmd
		return e
	}
	exit := func(pid int) procEvent {
		e := fork(pid, 0)
		e.kind, e.parentCmd, e.ts = evExit, false, e.ts+100
		return e
	}
	r.events.list = []procEvent{
		fork(70, 10), exit(70), // fork only, of a sampled parent
		fork(80, 10), exec(80, "/bin/sh -c work"), // a shell that forks before and after...
		fork(81, 80), exit(81), // ...its child sees the shell's command line, not the daemon's
		exit(80),
		fork(91, 90), exit(91), // a parent the recorder does not know
	}
	must(t, r.sample(t2, false))
	must(t, r.shutdown())
	r.db.Close()

	db, err := duck.Open(dataDir)
	must(t, err)
	defer db.Close()
	got := map[int]string{}
	rows, _ := db.Query(`SELECT pid, cmdline FROM processes`)
	for rows.Next() {
		var pid int
		var cmd string
		rows.Scan(&pid, &cmd)
		got[pid] = cmd
	}
	rows.Close()
	for pid, w := range map[int]string{70: "/bin/daemon -x", 80: "/bin/sh -c work", 81: "/bin/sh -c work", 91: "/bin/other -x"} {
		if got[pid] != w {
			t.Errorf("pid %d: cmdline %q, want %q", pid, got[pid], w)
		}
	}
}

func TestSkipOnOverrun(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "a", 100, 0)
	dataDir := t.TempDir()
	r, err := New(Config{DataDir: dataDir, Interval: 200 * time.Millisecond, FDInterval: time.Second,
		Duration: 1500 * time.Millisecond, ProcRoot: fp.root}, NewLogger(log.New(io.Discard, "", 0), LevelInfo))
	must(t, err)
	n := 0
	r.afterSample = func() {
		n++
		if n == 2 {
			time.Sleep(650 * time.Millisecond) // overruns ~3 slots
		}
	}
	must(t, r.Run(context.Background()))
	db, _ := duck.Open(dataDir)
	defer db.Close()
	var skipped, guard, samples int
	db.QueryRow(`SELECT COUNT(*) FROM samples WHERE skipped = 1`).Scan(&skipped)
	db.QueryRow(`SELECT COUNT(*) FROM samples WHERE skipped = 0`).Scan(&samples)
	db.QueryRow(`SELECT COUNT(*) FROM guard_events WHERE kind = 'skip'`).Scan(&guard)
	if skipped < 2 || skipped > 4 || guard != skipped {
		t.Errorf("skipped=%d guard events=%d, want 2..4 and equal", skipped, guard)
	}
	// 1.5s at 200ms is ~8 slots: the skipped ones must not run back to back.
	if samples+skipped > 9 {
		t.Errorf("samples=%d skipped=%d: more slots than time allows", samples, skipped)
	}
}

func TestCPUBudget(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	defer r.db.Close()
	r.cfg.CPUBudget = 0.02
	r.cfg.BudgetWindow = 5 * time.Minute
	r.fdInterval = 2 * time.Minute
	t0 := time.UnixMilli(1790001000000)
	b := &store.Batch{}
	var cpu, fd int64
	i := 0
	// run feeds n samples, 30 s apart, with cpuUS of CPU and fdUS of fd walk each.
	run := func(n int, cpuUS, fdUS int64) {
		for ; n > 0; n-- {
			i++
			cpu, fd = cpu+cpuUS, fd+fdUS
			r.checkBudget(t0.Add(time.Duration(i)*30*time.Second), cpu, fd, b)
		}
	}
	r.checkBudget(t0, 0, 0, b)
	// 1% of a core for 5 minutes: within budget.
	run(10, 300_000, 150_000)
	if r.fdInterval != 2*time.Minute || len(b.Guard) != 0 {
		t.Fatalf("within budget: fd-interval %s, guard %v", r.fdInterval, b.Guard)
	}
	// 4% of a core, a tenth of it fd walks: the interval stays, and the
	// guard says so once however long it lasts.
	run(40, 1_200_000, 120_000)
	if r.fdInterval != 2*time.Minute || len(b.Guard) != 1 || b.Guard[0].Kind != "budget_exceeded" {
		t.Fatalf("over budget, cheap fd walks: fd-interval %s, guard %+v", r.fdInterval, b.Guard)
	}
	// Within budget again, then over it with fd walks as half of the cost:
	// the guard doubles the interval once and starts a new window.
	run(15, 300_000, 150_000)
	run(8, 1_200_000, 600_000)
	if last := b.Guard[len(b.Guard)-1]; r.fdInterval != 4*time.Minute || len(b.Guard) != 2 || last.Kind != "fd_interval_up" {
		t.Fatalf("over budget, costly fd walks: fd-interval %s, guard %+v", r.fdInterval, b.Guard)
	}
	// Still so: keeps doubling up to the cap, then reports once.
	run(400, 1_200_000, 600_000)
	last := b.Guard[len(b.Guard)-1]
	if r.fdInterval != maxFDInterval || last.Kind != "budget_exceeded" {
		t.Errorf("at cap: fd-interval %s, last guard %+v", r.fdInterval, last)
	}
	n := len(b.Guard)
	run(40, 1_200_000, 600_000)
	if len(b.Guard) != n {
		t.Errorf("at cap: reported again: %+v", b.Guard[n:])
	}
}

func TestMemoryGuard(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	defer r.db.Close()
	r.cfg.MemoryGuard = 100 << 20
	r.cfg.MaxCmdline = 64 << 10
	defer func(n int) { shedMinFiles = n }(shedMinFiles)
	shedMinFiles = 0 // these test processes hold few files
	r.cfg.BudgetWindow = 5 * time.Minute
	var live uint64
	r.heapLive = func() uint64 { return live }
	// Three processes holding 60, 30 and 10 tracked files.
	for i, n := range []int{60, 30, 10} {
		p := &procEntry{key: procKey{pid: 100 + i}, files: map[fileKey]*fileEntry{}}
		p.upd.Comm = fmt.Sprintf("p%d", i)
		for fd := range n {
			p.files[fileKey{fd: fd, target: "/f"}] = &fileEntry{id: int64(fd + 1), last: 1}
		}
		r.procs[p.key] = p
	}
	t0 := time.UnixMilli(1790001000000)
	b := &store.Batch{}
	live = 90 << 20
	r.checkMemory(t0, b)
	if len(b.Guard) != 0 || r.maxCmdline() != 64<<10 {
		t.Fatalf("below the guard: %+v, max cmdline %d", b.Guard, r.maxCmdline())
	}
	// Above it: the largest process alone is half of the entries.
	live = 120 << 20
	r.checkMemory(t0.Add(30*time.Second), b)
	if len(b.Guard) != 1 || b.Guard[0].Kind != "memory_shed" || r.maxCmdline() != shedCmdline ||
		!r.procs[procKey{pid: 100}].noFiles || r.procs[procKey{pid: 101}].noFiles || len(b.HeldCloses) != 60 {
		t.Fatalf("over the guard: %+v, max cmdline %d, closes %d", b.Guard, r.maxCmdline(), len(b.HeldCloses))
	}
	if d := b.Guard[0].Detail; !strings.Contains(d, "open files no longer tracked: 1 processes, 60 entries (most: pid 100 (p0) with 60)") {
		t.Errorf("detail: %s", d)
	}
	// Still above within the window: nothing more; after it, half again.
	r.checkMemory(t0.Add(2*time.Minute), b)
	if len(b.Guard) != 1 {
		t.Fatalf("within the window: %+v", b.Guard)
	}
	r.checkMemory(t0.Add(6*time.Minute), b)
	if len(b.Guard) != 2 || !r.procs[procKey{pid: 101}].noFiles || r.procs[procKey{pid: 102}].noFiles ||
		!strings.HasPrefix(b.Guard[1].Detail, "still ") {
		t.Fatalf("again: %+v", b.Guard)
	}
	// Between 3/4 and the guard: still shedding; below 3/4: back.
	live = 80 << 20
	r.checkMemory(t0.Add(7*time.Minute), b)
	if len(b.Guard) != 2 || r.maxCmdline() != shedCmdline {
		t.Fatalf("between: %+v", b.Guard)
	}
	// Below 3/4 but within a budget window of the last shed (at 6 min):
	// not yet, the heap right after a shed looks small.
	live = 70 << 20
	r.checkMemory(t0.Add(8*time.Minute), b)
	if len(b.Guard) != 2 {
		t.Fatalf("recovered too soon: %+v", b.Guard)
	}
	r.checkMemory(t0.Add(11*time.Minute), b)
	if len(b.Guard) != 3 || b.Guard[2].Kind != "memory_ok" || r.maxCmdline() != 64<<10 || !r.procs[procKey{pid: 100}].noFiles {
		t.Fatalf("recovered: %+v, max cmdline %d", b.Guard, r.maxCmdline())
	}
}

// eBPF events carry exit codes, signals, exec details and OOM kills.
func TestEBPFEvents(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "daemon", 100, 0)
	fp.set(20, "victim", 200, 0)
	r, dataDir := newTestRecorder(t, fp.root)
	r.events = newEventQueue()
	t1 := time.UnixMilli(1790001000000)
	t2 := t1.Add(30 * time.Second)
	must(t, r.sample(t1, true))

	boot := int64(1790000000000)
	daemon := procKey{pid: 10, start: boot + 1000}
	victim := procKey{pid: 20, start: boot + 2000}
	quick := procKey{pid: 50, start: t1.UnixMilli() + 3000} // only its exit was seen
	killed := procKey{pid: 51, start: t1.UnixMilli() + 4000}
	attrs := func(comm, cmd string) store.ProcUpdate {
		return store.ProcUpdate{PPID: 10, Comm: comm, Cmdline: cmd, Source: srcEBPF}
	}
	code2, sig9 := 2, 9
	exec := attrs("daemon", "/usr/bin/daemon --new")
	exec.Exe, exec.ExecTS = "/usr/bin/daemon", t1.UnixMilli()+1000
	r.events.list = []procEvent{
		{kind: evExec, pid: 10, ts: exec.ExecTS, haveStat: true, key: daemon, attrs: exec},
		{kind: evExit, pid: 50, ts: quick.start + 40, haveStat: true, key: quick, attrs: attrs("quick", ""), exitCode: &code2},
		{kind: evExec, pid: 51, ts: killed.start, haveStat: true, key: killed, attrs: attrs("sleep", "sleep 100")},
		{kind: evExit, pid: 51, ts: killed.start + 500, haveStat: true, key: killed, attrs: attrs("sleep", ""), signal: &sig9},
		{kind: evOOM, pid: 20, ts: t1.UnixMilli() + 20_000, haveStat: true, key: victim, attrs: attrs("victim", ""), rssKB: 512_000},
		{kind: evExit, pid: 20, ts: t1.UnixMilli() + 20_010, haveStat: true, key: victim, attrs: attrs("victim", ""), signal: &sig9},
	}
	r.events.received["ebpf_exec"] = 2
	fp.remove(20)
	must(t, r.sample(t2, false))
	must(t, r.shutdown())
	r.db.Close()

	db, err := duck.Open(dataDir)
	must(t, err)
	defer db.Close()
	life, err := query.Life(db, 0, t2.UnixMilli(), nil)
	must(t, err)
	exits := map[int]string{}
	for _, l := range life {
		exits[l.PID] = l.Exit() + " " + l.Source + " " + l.Command
	}
	for pid, want := range map[int]string{
		10: "- sample /usr/bin/daemon --new", 20: "OOM sample /bin/victim -x",
		50: "2 ebpf [quick]", 51: "SIGKILL ebpf sleep 100",
	} {
		if exits[pid] != want {
			t.Errorf("life pid %d: %q, want %q", pid, exits[pid], want)
		}
	}
	var exe string
	var execTS int64
	db.QueryRow(`SELECT exe, exec_ts FROM processes WHERE pid = 10`).Scan(&exe, &execTS)
	if exe != "/usr/bin/daemon" || execTS != exec.ExecTS {
		t.Errorf("exec of a sampled process: exe %q exec_ts %d", exe, execTS)
	}
	kills, err := query.OOMKills(db, 0, t2.UnixMilli(), 5)
	must(t, err)
	if len(kills) != 1 || kills[0].PID != 20 || kills[0].RSSKB != 512_000 || !kills[0].Snapshot ||
		len(kills[0].Top) == 0 || kills[0].Top[0].PID != 20 || kills[0].Top[0].RSSKB != 512_000 {
		t.Errorf("oom: %+v", kills)
	}
	var n int64
	db.QueryRow(`SELECT SUM(events) FROM recorder_stats WHERE source = 'ebpf_exec'`).Scan(&n)
	if n != 2 {
		t.Errorf("recorder_stats ebpf_exec = %d", n)
	}
}

// A short process first seen by a sample as a zombie (empty cmdline) keeps
// the command line from its exec event.
func TestZombieKeepsExecCmdline(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "daemon", 100, 0)
	r, dataDir := newTestRecorder(t, fp.root)
	r.events = newEventQueue()
	t1 := time.UnixMilli(1790001000000)
	must(t, r.sample(t1, true))
	boot := int64(1790000000000)
	key := procKey{pid: 70, start: boot + 1005*1000}
	r.events.list = []procEvent{{kind: evExec, pid: 70, ts: key.start, haveStat: true, key: key,
		attrs: store.ProcUpdate{PPID: 10, Comm: "burst", Cmdline: "/tmp/burst --run", Source: srcEBPF, Exe: "/tmp/burst", ExecTS: key.start}}}
	fp.set(70, "burst", 1005*100, 0)
	stat, _ := os.ReadFile(filepath.Join(fp.root, "70", "stat"))
	os.WriteFile(filepath.Join(fp.root, "70", "stat"), []byte(strings.Replace(string(stat), ") S ", ") Z ", 1)), 0o644)
	os.WriteFile(filepath.Join(fp.root, "70", "cmdline"), nil, 0o644)
	must(t, r.sample(t1.Add(30*time.Second), true))
	must(t, r.shutdown())
	r.db.Close()
	db, err := duck.Open(dataDir)
	must(t, err)
	defer db.Close()
	var cmd string
	db.QueryRow(`SELECT cmdline FROM processes WHERE pid = 70`).Scan(&cmd)
	if cmd != "/tmp/burst --run" {
		t.Errorf("cmdline %q", cmd)
	}
}

// Every exec a later exec of the same process replaced is an execs row
// (schema 17), for an event-only process (sh -> env -> echo) and a sampled
// one; processes keeps the last exec. An exec seen only through /proc (the
// sampled process's command line before its first exec event) has no time
// and no row.
func TestExecChain(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "daemon", 100, 0)
	r, dataDir := newTestRecorder(t, fp.root)
	r.events = newEventQueue()
	t1 := time.UnixMilli(1790001000000)
	must(t, r.sample(t1, true))
	boot := int64(1790000000000)
	key70 := procKey{pid: 70, start: boot + 1005*1000}
	key10 := procKey{pid: 10, start: boot + 1000} // fakeProc: start 100 ticks
	ts := t1.UnixMilli() + 1000
	exec := func(key procKey, at int64, comm, cmd, exe, args string) procEvent {
		return procEvent{kind: evExec, pid: key.pid, ts: at, haveStat: true, key: key, args: args,
			attrs: store.ProcUpdate{PPID: 1, UID: 1000, Comm: comm, Cmdline: cmd, Argv0Len: len(strings.Fields(cmd)[0]), Source: srcEBPF, Exe: exe, ExecTS: at}}
	}
	zero := 0
	r.events.list = []procEvent{
		exec(key70, ts, "sh", "sh -c exec env A=1 echo hi", "/usr/bin/sh", "sh\x00-c\x00exec env A=1 echo hi"),
		exec(key70, ts+1, "env", "env A=1 echo two words", "/usr/bin/env", "env\x00A=1\x00echo\x00two words"),
		exec(key70, ts+2, "echo", "echo two words", "/bin/echo", "echo\x00two words"),
		{kind: evExit, pid: 70, ts: ts + 3, haveStat: true, key: key70, exitCode: &zero},
		exec(key10, ts+4, "daemon", "/usr/bin/daemon --old", "/usr/bin/daemon", ""),
		exec(key10, ts+5, "daemon", "/usr/bin/daemon --new", "/usr/bin/daemon", ""),
	}
	os.WriteFile(filepath.Join(fp.root, "10", "cmdline"), []byte("/usr/bin/daemon\x00--new\x00"), 0o644)
	must(t, r.sample(t1.Add(30*time.Second), true))
	must(t, r.shutdown())
	r.db.Close()
	db, err := duck.Open(dataDir)
	must(t, err)
	defer db.Close()
	var got []string
	rows, err := db.Query(`SELECT pid, ts - ?, comm, exe, cmdline, argv0_len, replace(args, chr(0), '|') FROM execs ORDER BY ts`, ts)
	must(t, err)
	for rows.Next() {
		var pid, dt, argv0 int64
		var comm, exe, cmd, args string
		must(t, rows.Scan(&pid, &dt, &comm, &exe, &cmd, &argv0, &args))
		got = append(got, fmt.Sprintf("%d +%d %s %s %q %d %q", pid, dt, comm, exe, cmd, argv0, args))
	}
	rows.Close()
	want := []string{
		`70 +0 sh /usr/bin/sh "sh -c exec env A=1 echo hi" 2 "sh|-c|exec env A=1 echo hi"`,
		`70 +1 env /usr/bin/env "env A=1 echo two words" 3 "env|A=1|echo|two words"`,
		`10 +4 daemon /usr/bin/daemon "/usr/bin/daemon --old" 15 ""`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("execs:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for pid, w := range map[int]string{70: "echo two words", 10: "/usr/bin/daemon --new"} {
		var cmd string
		db.QueryRow(`SELECT cmdline FROM processes WHERE pid = ?`, pid).Scan(&cmd)
		if cmd != w {
			t.Errorf("processes pid %d: cmdline %q, want %q", pid, cmd, w)
		}
	}
}

// Held mode: an fd is stored once two consecutive walks saw it (with the
// first walk as first_seen); a deleted file at once; one seen once never.
func TestHeldFDs(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "app", 100, 0)
	fp.setTCP()
	fp.setFD(10, 3, "/var/log/app.log")
	fp.setFD(10, 4, "/tmp/brief")
	r, dataDir := newTestRecorder(t, fp.root)
	t1 := time.UnixMilli(1790001000000)
	t2, t3 := t1.Add(2*time.Minute), t1.Add(4*time.Minute)
	must(t, r.sample(t1, true))
	fp.setFD(10, 4, "")                    // brief: closed before the second walk
	fp.setFD(10, 5, "/tmp/gone (deleted)") // deleted: stored at first sight
	must(t, r.sample(t2, true))
	fp.setFD(10, 3, "")
	must(t, r.sample(t3, true))
	must(t, r.shutdown())
	r.db.Close()
	db, err := duck.Open(dataDir)
	must(t, err)
	defer db.Close()
	got := map[string][2]int64{}
	rows, _ := db.Query(`SELECT target, first_seen, COALESCE(last_seen, 0) FROM fds_held`)
	for rows.Next() {
		var tg string
		var f, l int64
		rows.Scan(&tg, &f, &l)
		got[tg] = [2]int64{f, l}
	}
	rows.Close()
	want := map[string][2]int64{
		"/var/log/app.log":    {t1.UnixMilli(), t2.UnixMilli()},
		"/tmp/gone (deleted)": {t2.UnixMilli(), t3.UnixMilli()},
	}
	if len(got) != len(want) {
		t.Errorf("fds_held: %v", got)
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: got %v want %v", k, got[k], w)
		}
	}
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM open_files`).Scan(&n)
	if n != 0 {
		t.Errorf("held mode wrote %d open_files rows", n)
	}
}

// An idle process's values and an unchanging file system's usage are written
// again hourly: retention deletes hours, and with them the only row.
func TestIdleSamplesHourly(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "idle", 100, 5)
	r, dataDir := newTestRecorder(t, fp.root)
	t1 := time.UnixMilli(1790002800000 + 10*60_000) // 10 minutes into a UTC hour
	// written when first seen and at the first sample of the next UTC hour
	// (50 minutes later), not an hour after the last row
	for _, d := range []time.Duration{0, 30 * time.Second, 49 * time.Minute, 50 * time.Minute, 51 * time.Minute} {
		must(t, r.sample(t1.Add(d), d == 0))
	}
	must(t, r.shutdown())
	r.db.Close()
	db, err := duck.Open(dataDir)
	must(t, err)
	defer db.Close()
	var got []int64
	rows, err := db.Query(`SELECT ts FROM proc_samples ORDER BY ts`)
	must(t, err)
	for rows.Next() {
		var ts int64
		rows.Scan(&ts)
		got = append(got, (ts-t1.UnixMilli())/60_000)
	}
	rows.Close()
	if fmt.Sprint(got) != "[0 50]" { // minutes after t1
		t.Errorf("proc_samples at minutes %v, want [0 50]", got)
	}

	u := &fsUsage{last: map[fsKey]store.FSSample{}}
	k := fsKey{1, "8:1", "/"}
	write := func(ts, bfree int64) bool {
		s := store.FSSample{MountID: 1, FrSize: 4096, Blocks: 100, BFree: bfree}
		return u.keep(k, &s, ts) && s.TS == ts
	}
	if !write(0, 50) || write(60_000, 50) || !write(120_000, 49) || write(3_000_000, 49) || !write(3_720_000, 49) {
		t.Error("fs usage: want rows when first seen, changed and in the next UTC hour")
	}
}

// With Metrics on, each sample publishes a snapshot: the system counters,
// the recorder's own sample, and stats summed over the samples (their rows
// are per-sample deltas). Published snapshots do not change afterwards.
func TestMetricsSnapshot(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "alpha", 100, 5)
	r, _ := newTestRecorder(t, fp.root)
	if r.Metrics() != nil {
		t.Fatal("a snapshot before any sample")
	}
	r.cfg.Metrics = true
	t1 := time.UnixMilli(1790001000000)
	// Deltas as the event sources report them, one batch each.
	r.pending.Stats = []store.StatRow{{Source: "ebpf_exec", Events: 3, Dropped: 1}}
	r.pending.Guard = []store.GuardEvent{{Kind: "budget_exceeded"}}
	must(t, r.sample(t1, true))
	first := r.Metrics()
	if first == nil || first.Samples != 1 || first.SysTS != t1.UnixMilli() || first.Sys.MemTotal != 1000000 ||
		first.Sample.TS != t1.UnixMilli() || first.Stats["ebpf_exec"] != [2]int64{3, 1} || first.Guard["budget_exceeded"] != 1 {
		t.Fatalf("after one sample: %+v", first)
	}
	r.pending.Stats = []store.StatRow{{Source: "ebpf_exec", Events: 4, Dropped: 2}}
	must(t, r.sample(t1.Add(30*time.Second), true))
	second := r.Metrics()
	if second.Samples != 2 || second.Stats["ebpf_exec"] != [2]int64{7, 3} || second.Guard["budget_exceeded"] != 1 {
		t.Errorf("after two samples: %d samples, stats %v, guard %v", second.Samples, second.Stats, second.Guard)
	}
	if first.Samples != 1 || first.Stats["ebpf_exec"] != [2]int64{3, 1} {
		t.Errorf("the first snapshot changed: %d samples, %v", first.Samples, first.Stats)
	}
}

// TestMemoryGuardDuringWalk: the guard also runs during an open-file walk,
// and while it sheds with the heap still above it the processes walked
// after that are not tracked. (An attack once took the recorder from 136 to
// 761 MiB in a single walk, before the per-sample check could act.)
func TestMemoryGuardDuringWalk(t *testing.T) {
	fp := newFakeProc(t)
	for i := range 4 {
		pid := 10 + i
		fp.set(pid, fmt.Sprintf("hog%d", i), 100+i, 0)
		for fd := range 10 {
			fp.setFD(pid, fd, fmt.Sprintf("/data/f%d", fd))
		}
	}
	r, _ := newTestRecorder(t, fp.root)
	defer r.db.Close()
	r.cfg.MemoryGuard = 15 << 20
	r.cfg.BudgetWindow = 5 * time.Minute
	// The heap: 1 MiB per tracked file.
	r.heapLive = func() uint64 {
		n := 0
		for _, p := range r.procs {
			n += len(p.files)
		}
		return uint64(n) << 20
	}
	r.heapNow = r.heapLive
	frees := 0
	defer func(c, m int, f func()) { walkCheckFDs, shedMinFiles, freeOSMemory = c, m, f }(walkCheckFDs, shedMinFiles, freeOSMemory)
	walkCheckFDs, shedMinFiles, freeOSMemory = 1, 5, func() { frees++ }

	must(t, r.sample(time.UnixMilli(1790001000000), false)) // the processes, no walk yet
	b := &store.Batch{}
	r.walkFDs(1790001030000, true, b)
	untracked, tracked := 0, 0
	for _, p := range r.procs {
		if p.noFiles {
			untracked++
		}
		tracked += len(p.files)
	}
	// Walked: 10 files, 20, then over the guard: the largest (10) shed;
	// 20 again: the last process is refused.
	if untracked != 2 || tracked != 20 || frees != 2 {
		t.Errorf("untracked %d (want 2), tracked files %d (want 20), memory returned %d times (want 2)", untracked, tracked, frees)
	}
	var kinds []string
	for _, g := range b.Guard {
		kinds = append(kinds, g.Kind+": "+g.Detail)
	}
	if len(b.Guard) != 2 || !strings.Contains(b.Guard[1].Detail, "during the open-file walk: 1 more processes not tracked") {
		t.Errorf("guard events:\n%s", strings.Join(kinds, "\n"))
	}
}

// TestFilesCap: a process holding more open files than MaxFilesPerProcess is
// not tracked, and a guard event names it; the others are tracked as usual.
func TestFilesCap(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "hog", 100, 0)
	for fd := range 30 {
		fp.setFD(10, fd, fmt.Sprintf("/data/f%d", fd))
	}
	fp.set(11, "normal", 101, 0)
	for fd := range 5 {
		fp.setFD(11, fd, fmt.Sprintf("/data/g%d", fd))
	}
	r, _ := newTestRecorder(t, fp.root)
	defer r.db.Close()
	r.cfg.MaxFilesPerProcess = 20
	must(t, r.sample(time.UnixMilli(1790001000000), false))
	b := &store.Batch{}
	r.walkFDs(1790001030000, true, b)
	hog, normal := r.procs[procKey{pid: 10, start: r.boot + 100*1000/100}], r.procs[procKey{pid: 11, start: r.boot + 101*1000/100}]
	if hog == nil || normal == nil {
		t.Fatalf("processes not found: %v", r.procs)
	}
	if !hog.noFiles || len(hog.files) != 0 || normal.noFiles || len(normal.files) == 0 {
		t.Errorf("hog untracked %v (%d files), normal untracked %v (%d files)", hog.noFiles, len(hog.files), normal.noFiles, len(normal.files))
	}
	if len(b.Guard) != 1 || b.Guard[0].Kind != "files_capped" ||
		!strings.Contains(b.Guard[0].Detail, "1 processes hold more than 20 open files (--max-files-per-process): their open files are not tracked (most: pid 10 (hog) with 30)") {
		t.Errorf("guard events: %+v", b.Guard)
	}
}

// TestHeldPerWalkLimit: at most maxNewHeldPerWalk new held files are
// recorded in one walk; the rest on the next walks (their first_seen kept).
func TestHeldPerWalkLimit(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "many", 100, 0)
	for fd := range 10 {
		fp.setFD(10, fd, fmt.Sprintf("/data/f%d", fd))
	}
	r, _ := newTestRecorder(t, fp.root)
	defer r.db.Close()
	defer func(n int) { maxNewHeldPerWalk = n }(maxNewHeldPerWalk)
	maxNewHeldPerWalk = 3
	must(t, r.sample(time.UnixMilli(1790001000000), false))
	var got []int
	var deferred []int64
	for w := range 3 {
		b := &store.Batch{}
		r.walkFDs(1790001030000+int64(w)*60_000, true, b)
		got = append(got, len(b.HeldInserts))
		var d int64
		for _, s := range b.Stats {
			if s.Source == "fd_walk_held_deferred" {
				d = s.Events
			}
		}
		deferred = append(deferred, d)
		for _, h := range b.HeldInserts {
			if h.FirstSeen != 1790001030000 {
				t.Errorf("fd %d: first seen %d, want the first walk's", h.FD, h.FirstSeen)
			}
		}
	}
	// First walk: seen once, nothing stored; then 3 a walk, 7 and 4 waiting.
	if fmt.Sprint(got) != "[0 3 3]" || fmt.Sprint(deferred) != "[0 7 4]" {
		t.Errorf("held inserts per walk %v (want [0 3 3]), deferred %v (want [0 7 4])", got, deferred)
	}
}

// The hourly mount snapshot and the hourly usage rows carry the same time
// (the sample's): df takes a mount's usage from the time the table shows it,
// and in the oldest hour kept no earlier snapshot has the mount (2026-11-12
// VM rerun: df listed 1-2 of 5-7 file systems for that hour).
func TestHourlyMountsWithUsage(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "idle", 100, 5)
	r, dataDir := newTestRecorder(t, fp.root)
	old := statfs
	statfs = func(string, *unix.Statfs_t) error { return nil }
	defer func() { statfs = old }()
	t1 := time.UnixMilli(1790002800000 + 50*60_000) // 50 minutes into a UTC hour
	r.mounts = &mountWatch{known: map[int]procfs.MountInfo{}, snapAt: t1.UnixMilli()}
	r.mounts.diff([]procfs.MountInfo{{ID: 1, Point: "/", Source: "/dev/vda1", FSType: "xfs", Dev: "252:1"}},
		t1.UnixMilli(), "present")
	wait := func() {
		for i := 0; i < 2000; i++ {
			r.fsUsage.mu.Lock()
			busy := r.fsUsage.busy
			r.fsUsage.mu.Unlock()
			if !busy {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("statfs round did not end")
	}
	for _, d := range []time.Duration{0, 30 * time.Second, 10 * time.Minute, 10*time.Minute + 30*time.Second} {
		must(t, r.sample(t1.Add(d), d == 0))
		wait()
	}
	must(t, r.shutdown())
	r.db.Close()
	db, err := duck.Open(dataDir)
	must(t, err)
	defer db.Close()
	hour := t1.Add(10 * time.Minute).UnixMilli()
	var snap, usage int64
	must(t, db.QueryRow(`SELECT MIN(ts) FROM mounts WHERE action = 'present' AND ts >= ?`, hour).Scan(&snap))
	must(t, db.QueryRow(`SELECT MIN(ts) FROM fs_samples WHERE ts >= ?`, hour).Scan(&usage))
	if snap != hour || usage != hour {
		t.Errorf("next hour: snapshot at %d, usage at %d; want both at the sample, %d", snap, usage, hour)
	}
}

// TestClockStep: a boot time that moves by more than 100 ms between system
// samples (the clock stepped) is a clock_step guard event; smaller moves
// (the two clocks read a few ms apart) are not.
func TestClockStep(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	r.boot = 1_790_000_000_000
	var b store.Batch
	r.noteClockStep(1_790_000_100_000, r.boot+3, &b)
	r.noteClockStep(1_790_000_110_000, r.boot-40, &b)
	if len(b.Guard) != 0 {
		t.Fatalf("small moves reported: %+v", b.Guard)
	}
	r.noteClockStep(1_790_000_120_000, r.boot+950, &b)
	if len(b.Guard) != 1 || b.Guard[0].Kind != "clock_step" || !strings.Contains(b.Guard[0].Detail, "+0.990 s") {
		t.Fatalf("step: %+v", b.Guard)
	}
	r.noteClockStep(1_790_000_130_000, r.boot+960, &b) // the new boot time is the reference
	if len(b.Guard) != 1 {
		t.Fatalf("after the step: %+v", b.Guard)
	}
}

// Schema 18: a failed exec is an execs row with its error and nothing else
// of the process changes; each exec's CPU is kept (execs.cpu for a replaced
// one, processes.exec_cpu for the last).
func TestExecFailAndCPU(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "daemon", 100, 0)
	r, dataDir := newTestRecorder(t, fp.root)
	r.events = newEventQueue()
	t1 := time.UnixMilli(1790001000000)
	must(t, r.sample(t1, true))
	boot := int64(1790000000000)
	key70 := procKey{pid: 70, start: boot + 1005*1000}
	ts := t1.UnixMilli() + 1000
	ev := func(kind evKind, at int64, comm, cmd, exe string, cpu, ret int) procEvent {
		return procEvent{kind: kind, pid: 70, ts: at, haveStat: true, key: key70, ret: ret,
			attrs: store.ProcUpdate{PPID: 1, UID: 1000, Comm: comm, Cmdline: cmd, Argv0Len: len(strings.Fields(cmd)[0]), Source: srcEBPF,
				Exe: exe, ExecTS: at, ExecCPU: cpu}}
	}
	zero := 0
	r.events.list = []procEvent{
		ev(evExec, ts, "python3", "python3 run.py", "/usr/bin/python3", 3, 0),
		ev(evExecFail, ts+1, "python3", "tool -v", "/usr/local/bin/tool", 4, -2),
		ev(evExecFail, ts+2, "python3", "tool -v", "/usr/bin/tool", 4, -13),
		ev(evExec, ts+3, "tool", "tool -v", "/bin/tool", 6, 0),
		{kind: evExit, pid: 70, ts: ts + 4, haveStat: true, key: key70, exitCode: &zero},
	}
	must(t, r.sample(t1.Add(30*time.Second), true))
	must(t, r.shutdown())
	r.db.Close()
	db, err := duck.Open(dataDir)
	must(t, err)
	defer db.Close()
	var got []string
	rows, err := db.Query(`SELECT ts - ?, comm, exe, cmdline, COALESCE(cpu, -1), ret FROM execs ORDER BY ts`, ts)
	must(t, err)
	for rows.Next() {
		var dt, cpu, ret int64
		var comm, exe, cmd string
		must(t, rows.Scan(&dt, &comm, &exe, &cmd, &cpu, &ret))
		got = append(got, fmt.Sprintf("+%d %s %s %q cpu %d ret %d", dt, comm, exe, cmd, cpu, ret))
	}
	rows.Close()
	want := []string{
		`+0 python3 /usr/bin/python3 "python3 run.py" cpu 2 ret 0`,
		`+1 python3 /usr/local/bin/tool "tool -v" cpu 3 ret -2`,
		`+2 python3 /usr/bin/tool "tool -v" cpu 3 ret -13`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("execs:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	var comm, exe string
	var cpu int64
	must(t, db.QueryRow(`SELECT comm, exe, exec_cpu FROM processes WHERE pid = 70`).Scan(&comm, &exe, &cpu))
	if comm != "tool" || exe != "/bin/tool" || cpu != 5 {
		t.Errorf("processes: %s %s cpu %d, want tool /bin/tool cpu 5", comm, exe, cpu)
	}
}

// TestSnapshotsHourly (schema 19): a snapshot source is written whole at its
// first read, at its first read in each UTC hour and when its keys change,
// else only its changed lines; a moment 65 minutes after the whole copy is
// still rebuilt through the loader's window (store.SnapshotsBackMS).
func TestSnapshotsHourly(t *testing.T) {
	r, _ := newTestRecorder(t, newFakeProc(t).root)
	r.sys.snaps = map[string]*snapState{} // as sampleSnapshots makes it
	const hour = int64(3_600_000)
	base := int64(499083) * hour // a UTC hour's start
	line := func(k, v string) procfs.SnapLine { return procfs.SnapLine{Key: k, Line: k + " " + v} }
	reads := []struct {
		ts    int64
		lines []procfs.SnapLine
		whole bool
	}{
		{base + 5_000, []procfs.SnapLine{line("a", "1"), line("b", "1")}, true},         // first read
		{base + 5*60_000, []procfs.SnapLine{line("a", "2"), line("b", "1")}, false},     // 5 minutes: only the change
		{base + 59*60_000, []procfs.SnapLine{line("a", "2"), line("b", "1")}, false},    // nothing changed
		{base + hour + 10_000, []procfs.SnapLine{line("a", "2"), line("b", "1")}, true}, // a new UTC hour
		{base + hour + 60_000, []procfs.SnapLine{line("a", "2"), line("c", "1")}, true}, // keys changed
		{base + hour + 30*60_000, []procfs.SnapLine{line("a", "3"), line("c", "1")}, false},
	}
	dir := t.TempDir()
	s, err := pqstore.Open(dir, pqstore.Options{FlushInterval: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	for _, rd := range reads {
		b := &store.Batch{Sample: store.Sample{TS: rd.ts}}
		r.snapRows(rd.ts, b, "modules", rd.lines)
		whole, changed := 0, 0
		for _, row := range b.Snapshots {
			if row.Full {
				whole++
			} else {
				changed++
			}
		}
		if rd.whole && (whole != len(rd.lines) || changed != 0) || !rd.whole && whole != 0 {
			t.Errorf("read at +%d s: %d whole, %d changed rows, want whole=%v", (rd.ts-base)/1000, whole, changed, rd.whole)
		}
		if err := s.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// The last whole copy is at +61 min; at +126 min only +91 min's change follows it.
	at := base + hour + 66*60_000
	db, err := duck.OpenWindow(dir, duck.Window{From: at, To: at})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	lines, _, ok, err := query.FileAt(db, "modules", at)
	if err != nil || !ok || strings.Join(lines, "|") != "a 3|c 1" {
		t.Errorf("at +126 min: %q %v %v, want \"a 3|c 1\"", lines, ok, err)
	}
}

// TestSnapshotsDiff (schema 20): a source whose keys change (/proc/locks: a
// lock taken or released) is written as removals and new lines, not a whole
// copy, when the lines kept stay in order; FileAt rebuilds every read
// exactly, through a real store, whatever the changes (reorders: whole).
func TestSnapshotsDiff(t *testing.T) {
	for seed := range uint64(10) {
		snapshotsDiff(t, seed)
	}
}

func snapshotsDiff(t *testing.T, seed uint64) {
	r, _ := newTestRecorder(t, newFakeProc(t).root)
	r.sys.snaps = map[string]*snapState{}
	rng := rand.New(rand.NewPCG(seed, 2))
	const hour = int64(3_600_000)
	base := int64(499083) * hour
	dir := t.TempDir()
	s, err := pqstore.Open(dir, pqstore.Options{FlushInterval: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	type file struct {
		ts    int64
		lines []string
	}
	var files []file
	var cur []procfs.SnapLine
	next := 0
	for i := range 200 {
		ts := base + int64(i)*10_000 // 200 reads, 33 minutes: one hour
		reordered := false
		switch op := rng.IntN(10); {
		case op < 3 && len(cur) > 0: // a lock released
			j := rng.IntN(len(cur))
			cur = slices.Delete(slices.Clone(cur), j, j+1)
		case op < 6: // a lock taken, anywhere
			next++
			k := fmt.Sprintf("k%d", next)
			cur = slices.Insert(slices.Clone(cur), rng.IntN(len(cur)+1), procfs.SnapLine{Key: k, Line: k + " v0"})
		case op < 8 && len(cur) > 0: // a line changed
			cur = slices.Clone(cur)
			j := rng.IntN(len(cur))
			cur[j].Line = fmt.Sprintf("%s v%d", cur[j].Key, i)
		case op == 8 && len(cur) > 1: // the order changed
			cur = slices.Clone(cur)
			cur[0], cur[len(cur)-1] = cur[len(cur)-1], cur[0]
			reordered = true
		}
		b := &store.Batch{Sample: store.Sample{TS: ts}}
		r.snapRows(ts, b, "locks", cur)
		whole := false
		for _, row := range b.Snapshots {
			whole = whole || row.Full
		}
		// A whole copy only at the first read, after a reorder, or for a
		// file of at most one line (a change row is then no smaller).
		if whole && i > 0 && !reordered && len(cur) > 1 {
			t.Errorf("seed %d, read %d: a whole copy, not a diff (%d lines)", seed, i, len(cur))
		}
		if err := s.Write(b); err != nil {
			t.Fatal(err)
		}
		var want []string
		for _, l := range cur {
			want = append(want, l.Line)
		}
		files = append(files, file{ts, want})
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := duck.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, f := range files {
		lines, _, ok, err := query.FileAt(db, "locks", f.ts)
		if err != nil || !ok || !slices.Equal(lines, f.lines) {
			t.Fatalf("seed %d at +%d s: %q, want %q (%v %v)", seed, (f.ts-base)/1000, lines, f.lines, ok, err)
		}
	}
}

// After the store dropped held rows (a write failure that lasted), what is
// written only when it changed is written whole at the next sample: an idle
// process's values, an unchanging file system's usage; then only changes
// again. The store's callback (Options.Dropped) sets the mark.
func TestRewriteAfterDrop(t *testing.T) {
	fp := newFakeProc(t)
	fp.set(10, "idle", 100, 5)
	r, dataDir := newTestRecorder(t, fp.root)
	t1 := time.UnixMilli(1790002800000 + 10*60_000)
	must(t, r.sample(t1, true))
	must(t, r.sample(t1.Add(30*time.Second), false))
	r.cfg.Parquet.Dropped(t1.Add(40 * time.Second).UnixMilli())
	for _, d := range []time.Duration{60 * time.Second, 90 * time.Second} {
		must(t, r.sample(t1.Add(d), false))
	}
	must(t, r.shutdown())
	r.db.Close()
	db, err := duck.Open(dataDir)
	must(t, err)
	defer db.Close()
	var got []int64
	rows, err := db.Query(`SELECT ts FROM proc_samples ORDER BY ts`)
	must(t, err)
	for rows.Next() {
		var ts int64
		rows.Scan(&ts)
		got = append(got, (ts-t1.UnixMilli())/1000)
	}
	rows.Close()
	if fmt.Sprint(got) != "[0 60]" { // seconds after t1
		t.Errorf("proc_samples at seconds %v, want [0 60]", got)
	}

	m := &rewriteMark{}
	u := &fsUsage{last: map[fsKey]store.FSSample{}, rewrite: m}
	k := fsKey{1, "8:1", "/"}
	write := func(ts int64) bool {
		s := store.FSSample{MountID: 1, FrSize: 4096, Blocks: 100, BFree: 50}
		return u.keep(k, &s, ts) && s.TS == ts
	}
	if !write(0) || write(60_000) {
		t.Fatal("fs usage: want a row when first seen only")
	}
	m.set(90_000)
	if !write(120_000) || write(180_000) {
		t.Error("fs usage: want a row after the drop, then none")
	}
	var none *rewriteMark
	if none.hourly(0, 60_000) || !none.hourly(0, store.NetSnapshotMS) || none.fiveMin(0, 60_000) || !m.fiveMin(60_000, 100_000) {
		t.Error("rewriteMark")
	}
}
