package query

import (
	"fmt"
	"strings"

	"clifr/internal/procfs"
	"clifr/internal/store"
)

// ProcScope finds a process's cgroup and mount namespace at a moment, for
// the BCC tools' recorded stand-ins for --cgroupmap and --mntnsmap. Both are
// read when clifrd first samples a process; one that lived only between
// samples (known from its events) has neither, so it takes its nearest
// recorded ancestor's: a child starts in its parent's cgroup and mount
// namespace. Not through PID 1 or kthreadd (PID 2): systemd moves a child
// into its unit's cgroup before the exec, and kernel threads are no one's.
type ProcScope struct {
	byPID map[int][]scopeProc
}

type scopeProc struct {
	ppid       int
	start, end int64 // end: math.MaxInt64 while alive
	cgroup     string
	mntns      int64 // -1: not recorded
}

// scopeSlack: how long before the window an ancestor may have ended (a
// process not sampled lived less than a sample interval).
const scopeSlack = 10 * 60_000

// LoadProcScope loads the processes alive in [from, to] or shortly before.
func LoadProcScope(db *store.DB, from, to int64) (*ProcScope, error) {
	rows, err := db.Query(`SELECT pid, ppid, start_time, COALESCE(exit_ts, ended, last_seen, ?3), COALESCE(cgroup, ''),
			COALESCE(ns_mnt, -1)
		FROM `+procByKey+` WHERE first_seen <= ?2 AND COALESCE(exit_ts, ended, last_seen, ?3) >= ?1`,
		from-scopeSlack, to, openEnd)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	s := &ProcScope{byPID: map[int][]scopeProc{}}
	for rows.Next() {
		var pid int
		var p scopeProc
		if err := rows.Scan(&pid, &p.ppid, &p.start, &p.end, &p.cgroup, &p.mntns); err != nil {
			return nil, err
		}
		s.byPID[pid] = append(s.byPID[pid], p)
	}
	return s, rows.Err()
}

// at is the process pid at ts: the one started last at or before ts.
func (s *ProcScope) at(pid int, ts int64) (scopeProc, bool) {
	var best scopeProc
	found := false
	for _, p := range s.byPID[pid] {
		if p.start <= ts && (!found || p.start > best.start) {
			best, found = p, true
		}
	}
	return best, found
}

// Scope is what ProcScope found for a process.
type Scope struct {
	Cgroup    string // /proc/PID/cgroup's text; "" unknown
	MntNS     int64  // -1 unknown
	Inherited bool   // from an ancestor
}

// Of returns the scope of process pid at ts.
func (s *ProcScope) Of(pid int, ts int64) Scope {
	sc := Scope{MntNS: -1}
	p, ok := s.at(pid, ts)
	for depth := 0; ok && depth < 64; depth++ {
		if sc.Cgroup == "" && p.cgroup != "" {
			sc.Cgroup, sc.Inherited = p.cgroup, sc.Inherited || depth > 0
		}
		if sc.MntNS < 0 && p.mntns >= 0 {
			sc.MntNS, sc.Inherited = p.mntns, sc.Inherited || depth > 0
		}
		if sc.Cgroup != "" && sc.MntNS >= 0 || p.ppid <= 2 {
			break
		}
		p, ok = s.at(p.ppid, p.start)
	}
	return sc
}

// ScopeFilter is --cgroup, --mntns and --container: each set one must match.
type ScopeFilter struct {
	Cgroup    string                   // a path in systemd's hierarchy: it and the cgroups below it
	MntNS     int64                    // 0: none
	Container func(cgroup string) bool // ContainerFilter's test; nil: none
}

// Active reports whether any filter is set.
func (f ScopeFilter) Active() bool { return f.Cgroup != "" || f.MntNS != 0 || f.Container != nil }

// ScopeCount counts a filter's lines for its header.
type ScopeCount struct {
	Kept, Inherited, Unknown int
}

// Match reports whether a scope matches; unknown: what the filter needs
// was not recorded for the process or its ancestors.
func (f ScopeFilter) Match(sc Scope) (match, unknown bool) {
	if f.Cgroup != "" || f.Container != nil {
		if sc.Cgroup == "" {
			return false, true
		}
		if f.Cgroup != "" {
			path, _, ok := procfs.SystemdCgroup(sc.Cgroup)
			want := strings.TrimSuffix(f.Cgroup, "/")
			if !ok || path != want && !strings.HasPrefix(path, want+"/") && want != "" {
				return false, false
			}
		}
		if f.Container != nil && !f.Container(sc.Cgroup) {
			return false, false
		}
	}
	if f.MntNS != 0 {
		if sc.MntNS < 0 {
			return false, true
		}
		if sc.MntNS != f.MntNS {
			return false, false
		}
	}
	return true, false
}

// Keep applies the filter to the process pid at ts and counts.
func (f ScopeFilter) Keep(s *ProcScope, pid int, ts int64, n *ScopeCount) bool {
	sc := s.Of(pid, ts)
	ok, unknown := f.Match(sc)
	switch {
	case unknown:
		n.Unknown++
	case ok:
		n.Kept++
		if sc.Inherited {
			n.Inherited++
		}
	}
	return ok
}

// Note is the header line of a filter's counts ("" when nothing to say).
func (n ScopeCount) Note(what string) string {
	var parts []string
	if n.Inherited > 0 {
		parts = append(parts, fmt.Sprintf("%d of the %d lines matched by a parent's %s (the process lived between samples)",
			n.Inherited, n.Kept, what))
	}
	if n.Unknown > 0 {
		parts = append(parts, fmt.Sprintf("%d lines left out: their process's %s is not recorded (it and its parents lived between samples, or a child of PID 1 did)",
			n.Unknown, what))
	}
	return strings.Join(parts, "; ")
}

// ParseMntNS takes an inode number or lsns' "mnt:[N]".
func ParseMntNS(v string) (int64, error) {
	s := strings.TrimSuffix(strings.TrimPrefix(v, "mnt:["), "]")
	var n int64
	if _, err := fmt.Sscan(s, &n); err != nil || n <= 0 || fmt.Sprint(n) != s {
		return 0, fmt.Errorf("bad mount namespace %q: an inode number (lsns -t mnt)", v)
	}
	return n, nil
}
