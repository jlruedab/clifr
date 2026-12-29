package pqstore

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/parquet-go/parquet-go"
)

// readAll reads a file's rows with a buffer of n rows; count < 0 leaves the
// footer's row count, else it replaces it.
func readAll(t *testing.T, path string, n int, count int64) []statRow {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := newReader[statRow](f)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if count >= 0 {
		r.left = count
	}
	var out []statRow
	buf := make([]statRow, n)
	for {
		k, err := r.Read(buf)
		out = append(out, buf[:k]...)
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestRowReader(t *testing.T) {
	const buf = 64
	for _, rows := range []int{0, 1, buf - 1, buf, buf + 1, 3 * buf, 1000} {
		for _, group := range []int{1000, 50} { // one row group, and several
			path := filepath.Join(t.TempDir(), "f.parquet")
			f, err := os.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			w := parquet.NewGenericWriter[statRow](f, writerOptions...)
			want := make([]statRow, rows)
			for i := range want {
				want[i] = statRow{TS: int64(i), Source: "s", Events: int64(2 * i)}
				if _, err := w.Write(want[i : i+1]); err != nil {
					t.Fatal(err)
				}
				if (i+1)%group == 0 {
					w.Flush()
				}
			}
			if err := errors.Join(w.Close(), f.Close()); err != nil {
				t.Fatal(err)
			}
			// The footer's count, and wrong ones: too few, too many.
			for _, count := range []int64{-1, 0, int64(rows / 2), int64(rows + 500)} {
				got := readAll(t, path, buf, count)
				if len(got) != rows {
					t.Fatalf("%d rows in groups of %d, count %d: read %d", rows, group, count, len(got))
				}
				for i := range got {
					if got[i] != want[i] {
						t.Fatalf("row %d: %+v, want %+v", i, got[i], want[i])
					}
				}
			}
		}
	}
}

// TestMergeSmallParts: the cost of merging small parts follows their rows,
// not the read buffer (4096 rows: 200,000 allocations here, 69 MB).
func TestMergeSmallParts(t *testing.T) {
	dir := t.TempDir()
	var parts []string
	for i := range 12 {
		p := filepath.Join(dir, string(rune('a'+i))+".parquet")
		if err := writeFile(p, []statRow{{TS: int64(i), Source: "s", Events: 1}}); err != nil {
			t.Fatal(err)
		}
		parts = append(parts, p)
	}
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	if err := merge[statRow](parts, filepath.Join(dir, "out.parquet")); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&m1)
	if n := m1.Mallocs - m0.Mallocs; n > 50_000 {
		t.Errorf("merging 12 parts of one row: %d allocations (%d MB)", n, (m1.TotalAlloc-m0.TotalAlloc)>>20)
	}
}
