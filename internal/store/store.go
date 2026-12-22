// Package store holds what the recorder writes per sample (Batch and its
// rows), the Backend interface it writes to (internal/pqstore), and DB, the
// read side: a recording loaded into DuckDB (internal/duck).
//
// Entities (processes, sockets, socket owners, open files) are stored as time
// ranges. While an entity is open its last_seen is unset: it was seen at
// every sample since first_seen. last_seen is written when the entity closes,
// on clean shutdown, or recovered after a crash.
package store

import (
	"database/sql"
	"io/fs"
	"path/filepath"
)

// SchemaVersion is the version of the recorded data, stored in meta as
// schema_version. 1: recordings before 2026-10-19 (no key); 2: argv0_len,
// host identity and time zone; 3 (2026-10-21): sockstat columns in
// sys_samples, uname in meta; 4: net_counters; 5: links, addrs, routing; 6: kmsg; 7: units;
// 8: process fields (faults, scheduling, SHR, context switches, wchan,
// label, cgroup); 9: snapshots (whole files: swaps, modules, hostname),
// blockdevs, neighs; 10 (2026-11-08): netns in processes, tcp_conns and
// tcp_keyframes (containers' connections: other network namespaces); 11
// (2026-11-20): killer_pid, killer_uid, killer_comm in processes (who sent the
// signal that ended a process); 12-14 (2026-11-21/22): atop, iotop, sar
// counters; 15 (2026-11-23): the other namespaces of processes (ns_cgroup ..
// ns_uts) and meta netns_host (lsns); 16 (2026-11-25): memory balloon counters
// in sys_samples (balloon_pages, balloon_inflate, balloon_deflate); 17
// (2026-12-07): execs, a process's execs that a later one replaced
// (execsnoop); 18 (2026-12-08): failed execs and each exec's CPU (execs.ret,
// execs.cpu, processes.exec_cpu: execsnoop -x -C), tcp_retrans (tcpretrans),
// links.map_* (IFLA_MAP) and the snapshots source if_inet6 (netstat -ie); 19
// (2026-12-08): snapshots written whole hourly (OtherHour), not every 5
// minutes: a reader before 19 loads only 7 minutes back and would find no
// whole copy; 20 (2026-12-08): snapshots change rows also add lines (a new
// key at its position) and remove them (Pos SnapRemoved) instead of a whole
// copy when a source's keys change (/proc/locks: a lock taken or released);
// 21 (2026-12-22): proc_net and net_pairs, TCP traffic per process and device
// and per address pair (nethogs, iftop).
// Readers refuse versions newer than theirs.
const SchemaVersion = 21

type DB struct {
	*sql.DB
	// DataDir is the Parquet data directory the tables were loaded from.
	DataDir string
	// Prepare, if set, runs before every query and may rewrite it
	// (internal/duck: load the tables it names, or count rows without
	// loading them).
	Prepare func(query string) (string, error)
	// OnClose, if set, runs after the database is closed.
	OnClose func()
}

// Close closes the database, then runs OnClose.
func (d *DB) Close() error {
	err := d.DB.Close()
	if d.OnClose != nil {
		d.OnClose()
	}
	return err
}

// SizeBytes is the size of the Parquet data directory.
func (d *DB) SizeBytes() int64 { return dirSize(d.DataDir) }

func (d *DB) Meta(key string) string {
	var v string
	d.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	return v
}

func dirSize(dir string) int64 {
	var n int64
	filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if fi, err := d.Info(); err == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return n
}
