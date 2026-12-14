package pqstore

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

// File protection (Options.Protect, clifrd --protect-files; 2026-12-13): the
// recording survives an accidental rm -rf. The kernel refuses to delete,
// rename or change an immutable file, even for root; rm reports it and goes
// on. The store sets the flag on every data file once it is complete and
// clears it itself just before it replaces or deletes one (compaction,
// retention, the open files at every flush). A day's integrity log is
// append-only instead: the store goes on writing it. A directory that still
// holds such a file cannot be removed either.
//
// It is against accidents, not against someone who is root and means it:
// root can clear the flags (chattr -i, clifrd unprotect).
//
// Clearing does not depend on the option, so a store opened without it can
// still delete what an earlier run protected.

const (
	flagImmutable = 0x10 // linux/fs.h FS_IMMUTABLE_FL (chattr +i)
	flagAppend    = 0x20 // FS_APPEND_FL (chattr +a)
)

// The ioctls, replaced by tests (they need CAP_LINUX_IMMUTABLE).
var (
	getFileFlags = func(fd int) (uint32, error) { return unix.IoctlGetUint32(fd, unix.FS_IOC_GETFLAGS) }
	setFileFlags = func(fd int, v uint32) error { return unix.IoctlSetPointerInt(fd, unix.FS_IOC_SETFLAGS, int(v)) }
)

// changeFlags sets and clears flags of a regular file, keeping its others.
// changed: they were not so already.
func changeFlags(path string, set, clear uint32) (changed bool, err error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false, &fs.PathError{Op: "stat", Path: path, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return false, nil
	}
	old, err := getFileFlags(fd)
	if err != nil {
		return false, &fs.PathError{Op: "get flags", Path: path, Err: err}
	}
	v := old&^clear | set
	if v == old {
		return false, nil
	}
	if err := setFileFlags(fd, v); err != nil {
		return false, &fs.PathError{Op: "set flags", Path: path, Err: err}
	}
	return true, nil
}

func unprotectFile(path string) (bool, error) {
	return changeFlags(path, 0, flagImmutable|flagAppend)
}

// afterUnprotect runs fn, and once more after clearing the protection of
// paths when the kernel refused it (EPERM).
func afterUnprotect(fn func() error, paths ...string) error {
	err := fn()
	if !errors.Is(err, syscall.EPERM) {
		return err
	}
	any := false
	for _, p := range paths {
		if c, uerr := unprotectFile(p); uerr == nil {
			any = any || c
		} else if !errors.Is(uerr, fs.ErrNotExist) {
			err = errors.Join(err, uerr)
		}
	}
	if !any {
		return err
	}
	return fn()
}

// removeFile is os.Remove for a file of the store, protected or not.
func removeFile(path string) error {
	return afterUnprotect(func() error { return os.Remove(path) }, path)
}

// replaceDurable is RenameDurable onto a file of the store, protected or not.
func replaceDurable(from, to string) error {
	return afterUnprotect(func() error { return RenameDurable(from, to) }, to)
}

// protector sets the flags while protection is on. A nil one does nothing.
type protector struct {
	on   atomic.Bool
	logf func(string, ...any)
}

func (p *protector) set(path string, flag uint32) {
	if p == nil || !p.on.Load() {
		return
	}
	_, err := changeFlags(path, flag, 0)
	if err == nil || errors.Is(err, fs.ErrNotExist) { // gone: compacted or expired meanwhile
		return
	}
	if p.on.CompareAndSwap(true, false) {
		p.logf("pqstore: protect-files: %v%s; files written from now on are not protected", err, protectHint(err))
	}
}

// protectHint says what a failure to set the flags usually means.
func protectHint(err error) string {
	switch {
	case errors.Is(err, syscall.EPERM):
		return " (needs CAP_LINUX_IMMUTABLE: root, and the unit's CapabilityBoundingSet)"
	case errors.Is(err, syscall.ENOTTY), errors.Is(err, syscall.EOPNOTSUPP), errors.Is(err, syscall.EINVAL), errors.Is(err, syscall.ENOSYS):
		return " (this file system has no immutable files: ext4, XFS and Btrfs do)"
	}
	return ""
}

// noFlags: the file system has no flags to read, so none is set.
func noFlags(err error) bool {
	var pe *fs.PathError
	return errors.As(err, &pe) && pe.Op == "get flags"
}

// CanProtect tries the flags on a temporary file in dir.
func CanProtect(dir string) error {
	f, err := os.CreateTemp(dir, ".protect-*.tmp") // recover removes one a crash left
	if err != nil {
		return err
	}
	f.Close()
	defer removeFile(f.Name())
	for _, flag := range []uint32{flagImmutable, flagAppend} {
		if _, err := changeFlags(f.Name(), flag, flagImmutable|flagAppend); err != nil {
			return fmt.Errorf("%w%s", err, protectHint(err))
		}
		if _, err := unprotectFile(f.Name()); err != nil {
			return err
		}
	}
	return nil
}

// clearable: the store can delete paths, as far as their protection goes.
// The first protected one is tried: cleared and set again.
func clearable(paths []string) error {
	for _, p := range paths {
		v, err := protection(p)
		if err != nil || v == 0 {
			continue
		}
		if _, err := unprotectFile(p); err != nil {
			return err
		}
		_, err = changeFlags(p, v, 0)
		return err
	}
	return nil
}

// protection is which of the two flags a file has.
func protection(path string) (uint32, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	v, err := getFileFlags(fd)
	return v & (flagImmutable | flagAppend), err
}

// checkClearable refuses a recording with protected files when this process
// may not clear them (no CAP_LINUX_IMMUTABLE: a unit without it, a
// container). The store could neither merge nor expire them, replace the
// open files or store the next sealing key.
func checkClearable(dir string) error {
	if err := CanProtect(dir); !errors.Is(err, syscall.EPERM) {
		return nil // also a full disk, or a file system without flags
	}
	n := 0
	eachProtected(dir, func(p string, _ uint32) {
		if v, err := protection(p); err == nil && v != 0 {
			n++
		}
	})
	if n == 0 {
		return nil
	}
	return fmt.Errorf("%d files of the recording in %s are protected (immutable) and clifrd may not change that here: it needs the "+
		"capability CAP_LINUX_IMMUTABLE. Add it to CapabilityBoundingSet= of its systemd unit, or run \"clifrd unprotect\" as root "+
		"to record without protection. Nothing was changed", n, dir)
}

// eachProtected calls fn for every file protection covers, with its flag:
// the data files (dated and open), the integrity logs and the sealing state.
func eachProtected(dir string, fn func(path string, flag uint32)) {
	for _, t := range Tables {
		dated, open := DataFiles(dir, t)
		for _, p := range append(dated, open...) {
			fn(p, flagImmutable)
		}
	}
	for _, p := range integrityLogFiles(dir) {
		fn(p, flagAppend)
	}
	if p := sealStatePath(dir); fileExists(p) {
		fn(p, flagImmutable)
	}
}

func fileExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// startProtect brings the files already there in line with the option: with
// it the ones without the flag get it (written before, restored from a
// backup), without it the ones an earlier run protected lose it.
func (s *Store) startProtect() {
	if !s.opt.Protect {
		if n, _, err := Unprotect(s.dir); err != nil {
			s.opt.Logf("pqstore: protect-files is off, but files protected earlier stay so: %v%s", err, protectHint(err))
		} else if n > 0 {
			s.ilog.infof("protect-files is off: %d files protected earlier no longer are", n)
		}
		return
	}
	if err := CanProtect(s.dir); err != nil {
		s.opt.Logf("pqstore: protect-files: %v; recording without it", err)
		return
	}
	s.protect.on.Store(true)
	n := 0
	eachProtected(s.dir, func(p string, flag uint32) {
		s.protect.set(p, flag)
		n++
	})
	s.ilog.infof("protect-files is on: finished files are immutable (%d so far); clifrd unprotect undoes it", n)
}

// Unprotect clears the protection of a recording's files. It returns how
// many had it, of how many files.
func Unprotect(dir string) (cleared, files int, err error) {
	var errs []error
	eachProtected(dir, func(p string, _ uint32) {
		files++
		switch c, err := unprotectFile(p); {
		case c:
			cleared++
		case err != nil && !errors.Is(err, fs.ErrNotExist) && !noFlags(err):
			errs = append(errs, err)
		}
	})
	if len(errs) > 0 {
		return cleared, files, fmt.Errorf("%d files: %w", len(errs), errs[0])
	}
	return cleared, files, nil
}

// protectLog marks the integrity log of day append-only.
func (l *integrityLog) protectLog(day string) {
	l.protect.set(filepath.Join(l.dir, IntegrityDir, day+".log"), flagAppend)
}
