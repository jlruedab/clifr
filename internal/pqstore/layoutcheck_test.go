package pqstore

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/parquet-go/parquet-go"
)

// TestLayoutCheck measures proc_samples' on-disk size with clifrd's own
// writer: each hour file of a data directory rewritten as is (sample order)
// and sorted by (proc_id, ts). Opt-in (a measurement, not a check):
//
//	CLIFR_LAYOUT_DIR=/var/lib/clifr go test ./internal/pqstore -run LayoutCheck -v
func TestLayoutCheck(t *testing.T) {
	dir := os.Getenv("CLIFR_LAYOUT_DIR")
	if dir == "" {
		t.Skip("set CLIFR_LAYOUT_DIR to a data directory")
	}
	hourRE := regexp.MustCompile(`^\d\d\.parquet$`)
	var files []string
	for _, td := range []string{filepath.Join(dir, Dir("proc_samples")), filepath.Join(dir, "proc_samples")} {
		days, _ := os.ReadDir(td)
		for _, d := range days {
			if !d.IsDir() || d.Name() == "open" {
				continue
			}
			hs, _ := os.ReadDir(filepath.Join(td, d.Name()))
			for _, h := range hs {
				if hourRE.MatchString(h.Name()) {
					files = append(files, filepath.Join(td, d.Name(), h.Name()))
				}
			}
		}
	}
	if len(files) == 0 {
		t.Fatalf("no proc_samples hour files under %s", dir)
	}
	sort.Strings(files)
	tmp := t.TempDir()
	var rows, orig, asis, sorted int64
	colAsis, colSorted := map[string]int64{}, map[string]int64{}
	minGain, maxGain := 1.0, 0.0
	for i, f := range files {
		rs, err := readAllRows[procSampleRow](f)
		if err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(f)
		if err != nil {
			t.Fatal(err)
		}
		a := filepath.Join(tmp, fmt.Sprintf("a%d.parquet", i))
		s := filepath.Join(tmp, fmt.Sprintf("s%d.parquet", i))
		if err := writeFile(a, rs); err != nil {
			t.Fatal(err)
		}
		slices.SortStableFunc(rs, func(x, y procSampleRow) int {
			return cmp.Or(cmp.Compare(x.ProcID, y.ProcID), cmp.Compare(x.TS, y.TS))
		})
		if err := writeFile(s, rs); err != nil {
			t.Fatal(err)
		}
		na, nb := fileSize(t, a, colAsis), fileSize(t, s, colSorted)
		rows += int64(len(rs))
		orig += st.Size()
		asis += na
		sorted += nb
		if len(rs) > 1000 {
			g := 1 - float64(nb)/float64(na)
			minGain, maxGain = min(minGain, g), max(maxGain, g)
		}
		os.Remove(a)
		os.Remove(s)
	}
	mib := func(n int64) string { return fmt.Sprintf("%.2f MiB", float64(n)/(1<<20)) }
	t.Logf("%d hour files, %d rows", len(files), rows)
	t.Logf("on disk (clifrd's files): %s, %.1f B/row", mib(orig), float64(orig)/float64(rows))
	t.Logf("rewritten as is:          %s, %.1f B/row", mib(asis), float64(asis)/float64(rows))
	t.Logf("sorted (proc_id, ts):     %s, %.1f B/row, %.1f%% smaller than as is",
		mib(sorted), float64(sorted)/float64(rows), 100*(1-float64(sorted)/float64(asis)))
	t.Logf("per-hour gain (files > 1000 rows): %.1f%% .. %.1f%%", 100*minGain, 100*maxGain)
	cols := make([]string, 0, len(colAsis))
	for c := range colAsis {
		cols = append(cols, c)
	}
	sort.Slice(cols, func(i, j int) bool { return colAsis[cols[i]] > colAsis[cols[j]] })
	var b strings.Builder
	fmt.Fprintf(&b, "\n%-28s %12s %12s %7s\n", "column", "as is", "sorted", "gain")
	for _, c := range cols {
		fmt.Fprintf(&b, "%-28s %12d %12d %6.1f%%\n", c, colAsis[c], colSorted[c],
			100*(1-float64(colSorted[c])/float64(max(colAsis[c], 1))))
	}
	t.Log(b.String())
}

func readAllRows[T any](path string) ([]T, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r, err := newReader[T](f)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var out []T
	buf := make([]T, 4096)
	for {
		n, err := r.Read(buf)
		out = append(out, buf[:n]...)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
}

// fileSize returns a file's size and adds each column's compressed bytes to cols.
func fileSize(t *testing.T, path string, cols map[string]int64) int64 {
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, _ := f.Stat()
	pf, err := parquet.OpenFile(f, st.Size())
	if err != nil {
		t.Fatal(err)
	}
	for _, rg := range pf.Metadata().RowGroups {
		for _, c := range rg.Columns {
			cols[strings.Join(c.MetaData.PathInSchema, ".")] += c.MetaData.TotalCompressedSize
		}
	}
	return st.Size()
}
