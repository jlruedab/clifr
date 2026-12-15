package recorder

import (
	"os"
	"slices"
	"strconv"

	"clifr/internal/procfs"
	"clifr/internal/rtnl"
	"clifr/internal/store"
)

// snapReader is a snapshot source and how it is read: at every system
// sample, or every everyMS.
type snapReader struct {
	name    string
	read    func() ([]procfs.SnapLine, error)
	everyMS int64
}

// machineSnaps are read only on the real /proc (they describe this
// machine, not a fixture).
var machineSnaps = []snapReader{{"netns", readNetns, 0}, {"locks", readLocks, 0}, {"sysctl", readSysctl, sysctlReadMS},
	{"numa", readNUMA, sysctlReadMS}, {"conntrack", readConntrack, sysctlReadMS},
	{"mountstats", readMountstats, sysctlReadMS}, {"passwd", readPasswd, sysctlReadMS},
	{"group", readGroup, sysctlReadMS}, {"cpus", readCPUs, sysctlReadMS}, {"cpuinfo", readCPUInfo, sysctlReadMS},
	{"memory", readMemBlocks, memBlocksMS}}

// readConntrack is ctnetlink's per-CPU counters (conntrack -S): "cpu
// type=value ..." per CPU, nothing when nf_conntrack_netlink is not loaded.
func readConntrack() ([]procfs.SnapLine, error) {
	stats, _, err := rtnl.ConntrackStats()
	out := make([]procfs.SnapLine, 0, len(stats))
	for _, c := range stats {
		cpu := strconv.Itoa(c.CPU)
		line := cpu
		for _, a := range c.Attrs {
			line += " " + strconv.FormatUint(uint64(a[0]), 10) + "=" + strconv.FormatUint(uint64(a[1]), 10)
		}
		out = append(out, procfs.SnapLine{Key: cpu, Line: line})
	}
	return out, err
}

// sysctlReadMS: how often /proc/sys is read (some 1,600 files: 6-12 ms).
const sysctlReadMS = 60_000

// readNetns lists /run/netns as ip netns does: in directory order, each
// name with the id this namespace gives it ("name id", -1 for none).
func readNetns() ([]procfs.SnapLine, error) {
	d, err := os.Open("/run/netns")
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	names, err := d.Readdirnames(-1) // unsorted: the directory's order
	d.Close()
	if err != nil {
		return nil, err
	}
	out := make([]procfs.SnapLine, 0, len(names))
	for _, n := range names {
		id, _ := rtnl.NSID("/run/netns/" + n)
		out = append(out, procfs.SnapLine{Key: n, Line: n + " " + strconv.Itoa(id)})
	}
	return out, nil
}

// snapState is what was last written of a snapshot source: its lines by
// key, the keys in file order, and when it was last written whole.
type snapState struct {
	lines map[string]string
	keys  []string
	full  int64
	read  int64 // when it was last read
}

// sampleSnapshots adds the snapshot sources' rows (store.SnapshotRow): a
// source is written whole at its first read, at its first read in each UTC
// hour (store.OtherHour) and when its keys or their order changed; otherwise
// only its changed lines.
func (r *Recorder) sampleSnapshots(ts int64, b *store.Batch, fail func(string, error) bool) {
	s := r.sys
	if s.snaps == nil {
		s.snaps = map[string]*snapState{}
	}
	sources := make([]snapReader, 0, len(procfs.SnapSources)+len(machineSnaps))
	for _, src := range procfs.SnapSources {
		sources = append(sources, snapReader{src.Name, func() ([]procfs.SnapLine, error) { return r.fs.ReadSnap(src) }, src.EveryMS})
	}
	if s.sysfs {
		sources = append(sources, machineSnaps...)
		sources = append(sources, snapReader{"containers", r.readContainerNames, containerNamesMS})
	}
	for _, src := range sources {
		early := src.name == "containers" && r.ctrNew // a new container: its name now
		if st := s.snaps[src.name]; st != nil && src.everyMS > 0 && ts-st.read < src.everyMS && !early {
			continue
		}
		lines, err := src.read()
		if fail(src.name, err) {
			continue
		}
		r.snapRows(ts, b, src.name, lines)
	}
	if s.sysfs {
		r.sampleSessions(b, fail)
	}
}

// snapRows adds the rows of one read of a snapshot source at ts: the
// whole source at its first read, at its first read in each UTC hour and
// when its keys changed in a way snapDiff cannot write; otherwise only its
// changed lines, new lines and removed ones.
// Hourly, not every NetCountersFullMS (until schema 19, 2026-12-08): the
// 5-minute copies were half of the table (~16% of a desktop recording), and
// a crash loses only what was not flushed either way; a reader goes back
// store.SnapshotsBackMS.
func (r *Recorder) snapRows(ts int64, b *store.Batch, name string, lines []procfs.SnapLine) {
	s := r.sys
	keys := make([]string, len(lines))
	for i, l := range lines {
		keys[i] = l.Key
	}
	st := s.snaps[name]
	if st != nil && !s.rewrite.hourly(st.full, ts) && !slices.Equal(keys, st.keys) {
		if rows, ok := snapDiff(ts, name, st, lines, keys); ok {
			b.Snapshots = append(b.Snapshots, rows...)
			st.read, st.keys = ts, keys
			return
		}
	}
	if st == nil || s.rewrite.hourly(st.full, ts) || !slices.Equal(keys, st.keys) {
		st = &snapState{lines: make(map[string]string, len(lines)), keys: keys, full: ts, read: ts}
		s.snaps[name] = st
		for i, l := range lines {
			b.Snapshots = append(b.Snapshots, store.SnapshotRow{TS: ts, Source: name, Key: l.Key, Pos: i, Full: true, Line: l.Line})
			st.lines[l.Key] = l.Line
		}
		if len(lines) == 0 {
			b.Snapshots = append(b.Snapshots, store.SnapshotRow{TS: ts, Source: name, Pos: -1, Full: true})
		}
		return
	}
	st.read = ts
	for i, l := range lines {
		if st.lines[l.Key] != l.Line {
			b.Snapshots = append(b.Snapshots, store.SnapshotRow{TS: ts, Source: name, Key: l.Key, Pos: i, Line: l.Line})
			st.lines[l.Key] = l.Line
		}
	}
}

// snapDiff writes a read whose keys changed as change rows (schema 20): a
// removal (Pos store.SnapRemoved) for each key gone, then each new or
// changed line at its position. A reader removes, then inserts the new keys
// at their positions in increasing order, which rebuilds the file exactly
// when the keys kept are in the same order as before; else (or with
// repeated keys, or more rows than a whole copy) ok is false: a whole copy.
// /proc/locks changes its keys whenever a lock is taken or released: it was
// written whole 3,000 times in 4 days of a desktop recording (2026-12-08).
func snapDiff(ts int64, name string, st *snapState, lines []procfs.SnapLine, keys []string) ([]store.SnapshotRow, bool) {
	now := make(map[string]bool, len(keys))
	for _, k := range keys {
		if now[k] {
			return nil, false
		}
		now[k] = true
	}
	var rows []store.SnapshotRow
	kept := 0
	for _, k := range st.keys {
		if !now[k] {
			rows = append(rows, store.SnapshotRow{TS: ts, Source: name, Key: k, Pos: store.SnapRemoved})
			continue
		}
		// The kept keys must come in the same order as before.
		for kept < len(keys) {
			if _, old := st.lines[keys[kept]]; old {
				break
			}
			kept++
		}
		if kept == len(keys) || keys[kept] != k {
			return nil, false
		}
		kept++
	}
	for i, l := range lines {
		if old, ok := st.lines[l.Key]; !ok || old != l.Line {
			rows = append(rows, store.SnapshotRow{TS: ts, Source: name, Key: l.Key, Pos: i, Line: l.Line})
		}
	}
	if len(rows) >= max(len(lines), 1) {
		return nil, false
	}
	for _, r := range rows {
		if r.Pos == store.SnapRemoved {
			delete(st.lines, r.Key)
		} else {
			st.lines[r.Key] = r.Line
		}
	}
	return rows, true
}
