package pqstore

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/parquet-go/parquet-go"
)

// A file written to a temporary name, fsynced and renamed has its data on
// disk, but the rename itself is a change to the directory: until the
// directory is fsynced, a power loss can leave the old name (or none). Its
// order against later changes is not guaranteed either: compaction deletes
// an hour's parts after renaming the merged file, and without a directory
// sync the deletes could reach the disk and the rename not, losing the hour.

// onDirSync is called before each directory sync (tests).
var onDirSync func(dir string)

// SyncDir fsyncs a directory, making the renames, creations and deletions in
// it durable.
func SyncDir(dir string) error {
	if onDirSync != nil {
		onDirSync(dir)
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// RenameDurable renames from to to and fsyncs to's directory (and from's,
// when it is another one).
func RenameDurable(from, to string) error {
	if err := os.Rename(from, to); err != nil {
		return err
	}
	err := SyncDir(filepath.Dir(to))
	if fd := filepath.Dir(from); fd != filepath.Dir(to) {
		err = errors.Join(err, SyncDir(fd))
	}
	return err
}

// mkdirDurable is os.MkdirAll that also fsyncs the parent of every
// directory it creates, so a new day directory cannot vanish with the files
// renamed into it.
func mkdirDurable(dir string, perm fs.FileMode) error {
	var created []string
	for d := filepath.Clean(dir); ; d = filepath.Dir(d) {
		if st, err := os.Stat(d); err == nil {
			if !st.IsDir() {
				return &fs.PathError{Op: "mkdir", Path: d, Err: syscall.ENOTDIR}
			}
			break
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		created = append(created, d)
		if filepath.Dir(d) == d {
			break
		}
	}
	if len(created) == 0 {
		return nil
	}
	if err := os.MkdirAll(dir, perm); err != nil {
		return err
	}
	var errs []error
	for _, d := range created { // deepest first; each parent once
		errs = append(errs, SyncDir(filepath.Dir(d)))
	}
	return errors.Join(errs...)
}

// rowReader reads a file's rows, never asking parquet-go for more than are
// left. For every row asked beyond a row group's end, ReadRows (v0.32) tries
// to read another page of every column, allocating a page header each time:
// merging an hour of five-minute parts, a few dozen rows each, with a buffer
// of 4096 rows made 16 million of them, 5 GB (2026-12-29).
type rowReader[T any] struct {
	*parquet.GenericReader[T]
	left int64 // rows not yet read, by the file's footer
}

// Read is GenericReader's. Past the footer's count it still asks for a row:
// that gives io.EOF, or the rows a wrong count would hide.
func (r *rowReader[T]) Read(rows []T) (int, error) {
	if n := max(r.left, 1); n < int64(len(rows)) {
		rows = rows[:n]
	}
	n, err := r.GenericReader.Read(rows)
	r.left -= int64(n)
	return n, err
}

// newReader opens a file for rowReader. parquet.NewGenericReader panics on a
// file that is not Parquet (a damaged file): an error instead. Without it a
// damaged part crashed clifrd in compaction, at every flush.
func newReader[T any](f *os.File) (r *rowReader[T], err error) {
	defer func() {
		if p := recover(); p != nil {
			r, err = nil, fmt.Errorf("%s: %v", f.Name(), p)
		}
	}()
	g := parquet.NewGenericReader[T](f)
	return &rowReader[T]{g, g.NumRows()}, nil
}

// readSafely runs fn, turning a panic in parquet-go's reading of a damaged
// file into an error.
func readSafely(path string, fn func() error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("%s: %v", path, p)
		}
	}()
	return fn()
}
