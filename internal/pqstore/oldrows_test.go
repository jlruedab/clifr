package pqstore

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/parquet-go/parquet-go"
)

// oldRetrans is a tcp_retrans row of an imagined older clifrd: only two of
// the columns.
type oldRetrans struct {
	TS  int64 `parquet:"ts"`
	PID int32 `parquet:"pid"`
}

// TestOldRowsNotMerged: an hour with files of an older clifrd keeps them
// all, through restarts and later merges, until retention; its columns stay
// absent (NULL for the reader), not 0. Hours of this clifrd are merged.
func TestOldRowsNotMerged(t *testing.T) {
	dir := t.TempDir()
	hour := time.Now().UTC().Truncate(time.Hour)
	mixed, own := hour.Add(-2*time.Hour), hour.Add(-3*time.Hour)
	file := func(h time.Time, name string) string {
		return filepath.Join(dir, Dir("tcp_retrans"), h.Format("2006-01-02"), h.Format("15")+name+".parquet")
	}
	newRows := []tcpRetransRow{{TS: 1}, {TS: 2}}
	for _, p := range []string{file(mixed, "-05"), file(own, "-00"), file(own, "-05")} {
		if err := writeFile(p, newRows); err != nil {
			t.Fatal(err)
		}
	}
	old := file(mixed, "-00")
	if err := parquet.WriteFile(old, []oldRetrans{{1, 2}, {3, 4}, {5, 6}}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(old)
	for range 2 { // the second Open must not take the parts for merged ones
		s, err := Open(dir, Options{Logf: t.Logf})
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := s.compact(hour, func() {}); err != nil {
				t.Fatal(err)
			}
		}
		s.Close()
		if after, _ := os.ReadFile(old); string(after) != string(before) {
			t.Fatal("the older clifrd's file is gone or changed")
		}
		if !fileExists(file(mixed, "-05")) || fileExists(file(mixed, "")) {
			t.Fatal("the hour with an older file was merged")
		}
		if n := rowsIn(t, file(own, "")); n != 4 || fileExists(file(own, "-00")) {
			t.Fatalf("this clifrd's hour: %d rows, want 4 in one file", n)
		}
	}

	// Next to an hour file recover would delete the parts: merged then.
	if err := writeFile(file(mixed, ""), newRows); err != nil {
		t.Fatal(err)
	}
	s := &Store{dir: dir}
	g := []hourFile{{path: file(mixed, ""), table: "tcp_retrans", compacted: true}, {path: old, table: "tcp_retrans"}}
	if s.keepParts("k", g) {
		t.Error("parts kept beside their hour file")
	}
}

// Every table's own files have all its columns: they are merged.
func TestOwnColumns(t *testing.T) {
	for table := range tableRows {
		p := filepath.Join(t.TempDir(), "x.parquet")
		if err := WriteEmpty(table, p); err != nil {
			t.Fatal(err)
		}
		if lacksColumns(table, p) {
			t.Errorf("%s: its own file counts as an older one", table)
		}
		if len(tableRows[table].columns()) < 2 {
			t.Errorf("%s: columns %v", table, tableRows[table].columns())
		}
	}
}
