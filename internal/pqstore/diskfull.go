package pqstore

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"
)

// A full disk (ENOSPC, or the quota: EDQUOT) once stopped clifrd: the flush
// error ended the recorder, which systemd restarted only for it to fail
// again at its next flush, losing the buffered minutes each time and
// freeing nothing. Now a flush that fails for space deletes the store's
// oldest hour (all tables, never the newest diskFullKeep) and tries again,
// up to diskFullHours hours; if the disk is still full (filled by something
// else) clifrd keeps recording into memory, bounded by the memory guard,
// and tries again every flushRetry. Guard events and the journal say so.
//
// Any other flush error is handled the same way (2026-12-15): an rm -rf
// that deleted a file while it was written (protection covers only finished
// files) stopped clifrd, as would an I/O error or a read-only remount. A
// flush is all or nothing (staged files), so its rows wait in memory for
// the next try; guard events write_failed and write_ok.

const (
	diskFullKeep  = 2 * time.Hour
	diskFullHours = 24
	flushRetry    = time.Minute
	// writeErrRelog: a flush that keeps failing is logged again this often.
	writeErrRelog = time.Hour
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
	switch {
	case noSpace(err):
		if !s.diskFull {
			d := fmt.Sprintf("disk full: %s; recording into memory (bounded by the memory guard), trying again every %s", oneLine(err), flushRetry)
			s.opt.Logf("pqstore: %s", d)
			s.guard = append(s.guard, guardRow{TS: now.UnixMilli(), Kind: "disk_full", Detail: d})
		}
		s.diskFull, s.retryAt = true, now.Add(flushRetry)
		return nil
	case err != nil:
		if s.writeErr == nil || now.Sub(s.writeErrLogged) >= writeErrRelog {
			d := fmt.Sprintf("write failed: %s; recording into memory (bounded by the memory guard), trying again every %s", oneLine(err), flushRetry)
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
