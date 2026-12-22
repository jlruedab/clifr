package pqstore

import (
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"sort"
	"strings"
	"syscall"
	"time"

	"clifr/internal/store"
)

// A full disk (ENOSPC, or the quota: EDQUOT) once stopped clifrd: the flush
// error ended the recorder, which systemd restarted only for it to fail
// again at its next flush, losing the buffered minutes each time and
// freeing nothing. Now a flush that fails for space deletes the store's
// oldest hour (all tables, never the newest diskFullKeep) and tries again,
// up to diskFullHours hours; if the disk is still full (filled by something
// else) clifrd keeps recording into memory (see below for the bound) and
// tries again every flushRetry. Guard events and the journal say so.
//
// Any other flush error is handled the same way (2026-12-15): an rm -rf
// that deleted a file while it was written (protection covers only finished
// files) stopped clifrd, as would an I/O error or a read-only remount. A
// flush is all or nothing (staged files), so its rows wait in memory for
// the next try; guard events write_failed and write_ok.
//
// The memory guard does not bound those rows (it sheds open files, command
// lines and new processes and connections, not the samples): a read-only
// file system grew clifrd by about 2 MiB a minute at a 5 s interval on the
// desktop, toward the unit's MemoryMax, where it is killed and restarted
// into the same failure, losing all it held. So while flushes fail, the
// sample rows held may grow defaultHoldBytes (Options.HoldBytes) beyond what
// was held at the first failure (a busy server's normal flush is never
// dropped for one failure); past that, they are all dropped (a gap the
// samples table shows, and a write_failed guard event names) and the
// recorder writes again whole what it writes only when changed
// (Options.Dropped): kept rows after a dropped base would be read against a
// stale one. Kept: ended processes, sockets, connections and files, execs,
// OOM kills, guard events and meta (their growth stops at the memory guard,
// which only counts new processes and connections then).

const (
	diskFullKeep  = 2 * time.Hour
	diskFullHours = 24
	flushRetry    = time.Minute
	// writeErrRelog: a flush that keeps failing is logged again this often.
	writeErrRelog = time.Hour
	// defaultHoldBytes: Options.HoldBytes' default, in estimated row bytes
	// (rowBytes): the rows' memory is about twice that (the process
	// samples' index map, slices' spare capacity; 2026-12-15, desktop).
	defaultHoldBytes = 32 << 20
)

func noSpace(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

// Flush writes everything buffered and rewrites the open files (flushOnce),
// making room on a full disk. A failure is not returned: the rows stay in
// memory and the next try comes at the first write after flushRetry (Close
// returns what is still unwritten then).
func (s *Store) Flush() error {
	err := s.flushOnce()
	var freed []string
	var freedBytes int64
	for i := 0; noSpace(err) && i < diskFullHours; i++ {
		hour, n := s.freeOldestHour(time.Now())
		if hour == "" {
			break
		}
		freed, freedBytes = append(freed, hour), freedBytes+n
		err = s.flushOnce()
	}
	now := time.Now()
	if len(freed) > 0 {
		d := fmt.Sprintf("disk full: deleted the oldest recorded hours %s (UTC, %d bytes) to make room", hourRange(freed), freedBytes)
		if noSpace(err) {
			d += "; still full"
		}
		s.opt.Logf("pqstore: %s", d)
		s.guard = append(s.guard, guardRow{TS: now.UnixMilli(), Kind: "disk_full", Detail: d})
	}
	if err != nil {
		s.checkHold(now)
	} else {
		s.holdBase = -1
	}
	switch {
	case noSpace(err):
		if !s.diskFull {
			d := fmt.Sprintf("disk full: %s; recording into memory (%s more at most, then dropped), trying again every %s", oneLine(err), holdText(s.opt.HoldBytes), flushRetry)
			s.opt.Logf("pqstore: %s", d)
			s.guard = append(s.guard, guardRow{TS: now.UnixMilli(), Kind: "disk_full", Detail: d})
		}
		s.diskFull, s.retryAt = true, now.Add(flushRetry)
		return nil
	case err != nil:
		if s.writeErr == nil || now.Sub(s.writeErrLogged) >= writeErrRelog {
			d := fmt.Sprintf("write failed: %s; recording into memory (%s more at most, then dropped), trying again every %s", oneLine(err), holdText(s.opt.HoldBytes), flushRetry)
			if s.writeErr != nil {
				d = fmt.Sprintf("write still failing since %s: %s", s.writeErrLogged.Format(time.RFC3339), oneLine(err))
			}
			s.opt.Logf("pqstore: %s", d)
			s.guard = append(s.guard, guardRow{TS: now.UnixMilli(), Kind: "write_failed", Detail: d})
			s.writeErrLogged = now
		}
		s.writeErr, s.retryAt = err, now.Add(flushRetry)
		return nil
	}
	if s.diskFull {
		s.diskFull = false
		s.opt.Logf("pqstore: disk space again: written")
		s.guard = append(s.guard, guardRow{TS: now.UnixMilli(), Kind: "disk_ok", Detail: "disk space again: the rows held in memory are written"})
	}
	if s.writeErr != nil {
		s.writeErr = nil
		s.opt.Logf("pqstore: writing again: the rows held in memory are written")
		s.guard = append(s.guard, guardRow{TS: now.UnixMilli(), Kind: "write_ok", Detail: "writing again: the rows held in memory are written"})
	}
	return nil
}

// lostAtClose: Close's last flush failed too, so the rows held in memory
// are lost; clifrd says so and exits with an error.
func (s *Store) lostAtClose() error {
	if s.writeErr != nil {
		return fmt.Errorf("pqstore: the rows held in memory could not be written at the stop: %w", s.writeErr)
	}
	return errors.New("pqstore: the disk is full: the rows held in memory could not be written at the stop")
}

// oneLine is a joined error's first line, and how many more there are.
func oneLine(err error) string {
	lines := strings.Split(err.Error(), "\n")
	if len(lines) == 1 {
		return lines[0]
	}
	return fmt.Sprintf("%s (and %d more files)", lines[0], len(lines)-1)
}

func hourRange(h []string) string {
	if len(h) == 1 {
		return h[0]
	}
	return h[0] + " .. " + h[len(h)-1]
}

// freeOldestHour deletes every table's files of the oldest recorded hour,
// unless it is among the newest diskFullKeep or compaction is running (it
// may be merging that hour). It returns the hour ("2006-01-02 15:00", UTC)
// and the bytes freed, or "".
func (s *Store) freeOldestHour(now time.Time) (string, int64) {
	if s.busy.Load() {
		return "", 0
	}
	s.dirs.Lock()
	defer s.dirs.Unlock()
	hours := s.listHours()
	sort.SliceStable(hours, func(i, j int) bool { return hours[i].start().Before(hours[j].start()) })
	if len(hours) == 0 {
		return "", 0
	}
	oldest := hours[0].start()
	if !oldest.Before(now.UTC().Truncate(time.Hour).Add(-diskFullKeep + time.Hour)) {
		return "", 0
	}
	var n int64
	for _, h := range hours {
		if !h.start().Equal(oldest) {
			break
		}
		if st, err := os.Stat(h.path); err == nil {
			n += st.Size()
		}
		s.removeData(h.path, "disk-full")
	}
	return oldest.Format("2006-01-02 15:00"), n
}

// checkHold drops the held sample rows when, while flushes fail, they grew
// more than Options.HoldBytes since the first failure.
func (s *Store) checkHold(now time.Time) {
	if s.opt.HoldBytes < 0 {
		return
	}
	held := s.heldBytes()
	if s.holdBase < 0 {
		s.holdBase = held
		return
	}
	if held-s.holdBase <= s.opt.HoldBytes {
		return
	}
	rows, from, to := s.dropHeld()
	s.holdBase = 0
	d := fmt.Sprintf("write failed for too long: dropped the %d sample rows held in memory (about %.1f MiB, from %s to %s): the recording has a gap there",
		rows, float64(held)/(1<<20), time.UnixMilli(from).UTC().Format(time.RFC3339), time.UnixMilli(to).UTC().Format(time.RFC3339))
	s.opt.Logf("pqstore: %s", d)
	s.guard = append(s.guard, guardRow{TS: now.UnixMilli(), Kind: "write_failed", Detail: d})
	if s.opt.Dropped != nil {
		s.opt.Dropped(now.UnixMilli())
	}
}

// heldBytes estimates the memory of the rows dropHeld drops.
func (s *Store) heldBytes() int64 {
	return sliceBytes(s.samples) + sliceBytes(s.procSamples.rows) + sliceBytes(s.sockSamples.rows) + sliceBytes(s.mounts) +
		sliceBytes(s.sys) + sliceBytes(s.cpus) + sliceBytes(s.disks) + sliceBytes(s.netCounters) + sliceBytes(s.links) +
		sliceBytes(s.ifAddrs) + sliceBytes(s.routing) + sliceBytes(s.kmsg) + sliceBytes(s.units) + sliceBytes(s.cgroups) +
		sliceBytes(s.snapshots) + sliceBytes(s.blockDevs) + sliceBytes(s.neighs) + sliceBytes(s.fs) + sliceBytes(s.trans) +
		chunkBytes(&s.keyframes) + sliceBytes(s.reconcile) + sliceBytes(s.retrans) + sliceBytes(s.procNet) + sliceBytes(s.netPairs) + sliceBytes(s.stats) + sliceBytes(s.verify)
}

// dropHeld drops the sample rows held for the next flush: how many, and the
// samples' first and last time.
func (s *Store) dropHeld() (rows int, from, to int64) {
	from, to = s.lastAny, s.lastAny
	if len(s.samples) > 0 {
		from = s.samples[0].TS
	}
	rows = len(s.samples) + len(s.procSamples.rows) + len(s.sockSamples.rows) + len(s.mounts) + len(s.sys) + len(s.cpus) +
		len(s.disks) + len(s.netCounters) + len(s.links) + len(s.ifAddrs) + len(s.routing) + len(s.kmsg) + len(s.units) +
		len(s.cgroups) + len(s.snapshots) + len(s.blockDevs) + len(s.neighs) + len(s.fs) + len(s.trans) + s.keyframes.len() +
		len(s.reconcile) + len(s.retrans) + len(s.procNet) + len(s.netPairs) + len(s.stats) + len(s.verify)
	s.samples, s.mounts, s.sys, s.cpus, s.disks, s.netCounters, s.links, s.ifAddrs, s.routing = nil, nil, nil, nil, nil, nil, nil, nil, nil
	s.kmsg, s.units, s.cgroups, s.snapshots, s.blockDevs, s.neighs, s.fs, s.trans = nil, nil, nil, nil, nil, nil, nil, nil
	s.reconcile, s.retrans, s.stats, s.verify, s.procNet, s.netPairs = nil, nil, nil, nil, nil, nil
	s.keyframes = rowBuf[store.KeyframeRow]{}
	s.procSamples.reset()
	s.sockSamples.reset()
	debug.FreeOSMemory() // the dropped rows' memory back to the system
	return rows, from, to
}

// sliceBytes estimates the memory of rows: the struct size, plus the
// strings of up to holdSampleRows rows spread over them, scaled.
func sliceBytes[T any](rows []T) int64 {
	if len(rows) == 0 {
		return 0
	}
	step := max(1, len(rows)/holdSampleRows)
	var n, k int64
	for i := 0; i < len(rows); i += step {
		n += rowBytes(&rows[i])
		k++
	}
	return n * int64(len(rows)) / k
}

func chunkBytes[T any](b *rowBuf[T]) int64 {
	var n int64
	for _, c := range b.chunks {
		n += sliceBytes(c)
	}
	return n
}

// holdSampleRows: rows looked at per table by sliceBytes.
const holdSampleRows = 1024

// holdText is Options.HoldBytes for a message.
func holdText(n int64) string {
	if n < 0 {
		return "no limit:"
	}
	return fmt.Sprintf("%d MiB", n>>20)
}
