package pqstore

import (
	"os"
	"reflect"

	"github.com/parquet-go/parquet-go"
)

// keepParts reports whether an hour's files of a table (group k) stay as
// they are: some were written by an older clifrd, without columns added
// since. Merged, their rows would get 0 in those columns instead of NULL,
// and readers would take "not recorded" for a value (clifr iotop showed no
// I/O at all in the hour of an upgrade from 0.1.0). Readers take parts and
// merged files alike, and retention deletes them by their hour.
//
// The whole group stays, not only its older files: next to an hour file,
// recover takes every part for one already merged and deletes it. A group
// that has its hour file is merged for the same reason.
func (s *Store) keepParts(k string, g []hourFile) bool {
	if s.kept[k] {
		return true
	}
	for _, h := range g {
		if h.compacted {
			return false
		}
	}
	for _, h := range g {
		if lacksColumns(h.table, h.path) {
			if s.kept == nil {
				s.kept = map[string]bool{}
			}
			s.kept[k] = true
			return true
		}
	}
	return false
}

// lacksColumns: the file has not every column of the table's row type. A
// file that cannot be read is no such file (the merge reports it).
func lacksColumns(table, path string) bool {
	r, ok := tableRows[table]
	if !ok || CheckFile(path) != nil {
		return false
	}
	lacks := false
	err := readSafely(path, func() error {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return err
		}
		pf, err := parquet.OpenFile(f, st.Size(), parquet.SkipPageIndex(true), parquet.SkipBloomFilters(true))
		if err != nil {
			return err
		}
		has := map[string]bool{}
		for _, c := range pf.Schema().Columns() {
			has[c[0]] = true
		}
		for _, c := range r.columns() {
			lacks = lacks || !has[c]
		}
		return nil
	})
	return err == nil && lacks
}

// columns names the row type's columns.
func (r tableRow) columns() []string {
	var out []string
	for _, c := range parquet.SchemaOf(reflect.New(r.typ).Interface()).Columns() {
		out = append(out, c[0])
	}
	return out
}
