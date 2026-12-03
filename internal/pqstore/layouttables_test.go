package pqstore

import (
	"bytes"
	"cmp"
	"container/heap"
	"fmt"
	"github.com/parquet-go/parquet-go"
	"golang.org/x/sys/unix"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// TestLayoutTables measures every table of a data directory from the files'
// footers: bytes on disk, rows, bytes a row, and the largest columns of the
// biggest tables. Opt-in (a measurement, not a check):
//
//	CLIFR_LAYOUT_DIR=/var/lib/clifr go test ./internal/pqstore -run LayoutTables -v
func TestLayoutTables(t *testing.T) {
	dir := os.Getenv("CLIFR_LAYOUT_DIR")
	if dir == "" {
		t.Skip("set CLIFR_LAYOUT_DIR to a data directory")
	}
	type stat struct {
		name                   string
		files, bytes, rows     int64
		hourBytes, openBytes   int64
		sortedFiles, rowGroups int64
		cols                   map[string]int64
	}
	var all []*stat
	var total int64
	for _, table := range Tables {
		st := &stat{name: table, cols: map[string]int64{}}
		for _, td := range TableDirs(dir, table) {
			filepath.WalkDir(td, func(p string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() || !strings.HasSuffix(p, ".parquet") {
					return nil
				}
				f, err := os.Open(p)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				fi, _ := f.Stat()
				pf, err := parquet.OpenFile(f, fi.Size())
				if err != nil {
					t.Logf("%s: %v", p, err)
					return nil
				}
				st.files++
				st.bytes += fi.Size()
				st.rows += pf.NumRows()
				rel, _ := filepath.Rel(td, p)
				switch {
				case strings.HasPrefix(rel, "open/"):
					st.openBytes += fi.Size()
				case len(filepath.Base(p)) == len("00.parquet"):
					st.hourBytes += fi.Size()
				}
				sorted := false
				for _, rg := range pf.Metadata().RowGroups {
					st.rowGroups++
					if len(rg.SortingColumns) > 0 {
						sorted = true
					}
					for _, c := range rg.Columns {
						st.cols[strings.Join(c.MetaData.PathInSchema, ".")] += c.MetaData.TotalCompressedSize
					}
				}
				if sorted {
					st.sortedFiles++
				}
				return nil
			})
		}
		total += st.bytes
		all = append(all, st)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].bytes > all[j].bytes })
	mib := func(n int64) float64 { return float64(n) / (1 << 20) }
	var b strings.Builder
	fmt.Fprintf(&b, "\n%-17s %9s %6s %11s %8s %6s %6s %6s %7s\n", "table", "MiB", "share", "rows", "B/row", "files", "hour%", "open%", "sorted")
	for _, s := range all {
		if s.files == 0 {
			continue
		}
		fmt.Fprintf(&b, "%-17s %9.2f %5.1f%% %11d %8.1f %6d %5.0f%% %5.0f%% %7d\n", s.name, mib(s.bytes),
			100*float64(s.bytes)/float64(total), s.rows, float64(s.bytes)/float64(max(s.rows, 1)), s.files,
			100*float64(s.hourBytes)/float64(s.bytes), 100*float64(s.openBytes)/float64(s.bytes), s.sortedFiles)
	}
	fmt.Fprintf(&b, "%-17s %9.2f\n", "total", mib(total))
	for _, s := range all[:min(8, len(all))] {
		cols := make([]string, 0, len(s.cols))
		var sum int64
		for c, n := range s.cols {
			cols = append(cols, c)
			sum += n
		}
		sort.Slice(cols, func(i, j int) bool { return s.cols[cols[i]] > s.cols[cols[j]] })
		fmt.Fprintf(&b, "\n%s (%d row groups), columns by compressed bytes:\n", s.name, s.rowGroups)
		for _, c := range cols[:min(8, len(cols))] {
			fmt.Fprintf(&b, "  %-26s %10d %5.1f%%\n", c, s.cols[c], 100*float64(s.cols[c])/float64(max(sum, 1)))
		}
	}
	t.Log(b.String())
}

// TestLayoutSortTables rewrites the hour files of the biggest tables with
// clifrd's own writer, as is and sorted by each table's entity key, and
// compares the sizes (TestLayoutCheck does proc_samples). Opt-in:
//
//	CLIFR_LAYOUT_DIR=/var/lib/clifr go test ./internal/pqstore -run LayoutSortTables -v
func TestLayoutSortTables(t *testing.T) {
	dir := os.Getenv("CLIFR_LAYOUT_DIR")
	if dir == "" {
		t.Skip("set CLIFR_LAYOUT_DIR to a data directory")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n%-14s %-30s %9s %9s %9s %7s %13s\n", "table", "sorted by", "on disk", "as is", "sorted", "gain", "hourly gain")
	line := func(table, key string, r sortResult) {
		fmt.Fprintf(&b, "%-14s %-30s %9.2f %9.2f %9.2f %6.1f%% %5.1f..%5.1f%%\n", table, key,
			float64(r.orig)/(1<<20), float64(r.asis)/(1<<20), float64(r.sorted)/(1<<20),
			100*(1-float64(r.sorted)/float64(max(r.asis, 1))), 100*r.minGain, 100*r.maxGain)
	}
	line("snapshots", "source, key, ts, pos", measureSorted(t, dir, "snapshots", func(x, y snapshotRow) int {
		return cmp.Or(cmp.Compare(x.Source, y.Source), cmp.Compare(x.Key, y.Key), cmp.Compare(x.TS, y.TS), cmp.Compare(x.Pos, y.Pos))
	}))
	line("cpu_samples", "cpu, ts", measureSorted(t, dir, "cpu_samples", func(x, y cpuRow) int {
		return cmp.Or(cmp.Compare(x.CPU, y.CPU), cmp.Compare(x.TS, y.TS))
	}))
	line("processes", "id", measureSorted(t, dir, "processes", func(x, y processRow) int {
		return cmp.Compare(x.ID, y.ID)
	}))
	line("net_counters", "section, name, ts", measureSorted(t, dir, "net_counters", func(x, y netCounterRow) int {
		return cmp.Or(cmp.Compare(x.Section, y.Section), cmp.Compare(x.Name, y.Name), cmp.Compare(x.TS, y.TS))
	}))
	line("links", "ifindex, ts", measureSorted(t, dir, "links", func(x, y linkRow) int {
		return cmp.Or(cmp.Compare(x.Index, y.Index), cmp.Compare(x.TS, y.TS))
	}))
	line("fds_held", "pid, start_time, fd, first_seen", measureSorted(t, dir, "fds_held", func(x, y heldRow) int {
		return cmp.Or(cmp.Compare(x.PID, y.PID), cmp.Compare(x.StartTime, y.StartTime), cmp.Compare(x.FD, y.FD), cmp.Compare(x.FirstSeen, y.FirstSeen))
	}))
	line("units", "name, ts", measureSorted(t, dir, "units", func(x, y unitRow) int {
		return cmp.Or(cmp.Compare(x.Name, y.Name), cmp.Compare(x.TS, y.TS))
	}))
	line("disk_samples", "major, minor, ts", measureSorted(t, dir, "disk_samples", func(x, y diskRow) int {
		return cmp.Or(cmp.Compare(x.Major, y.Major), cmp.Compare(x.Minor, y.Minor), cmp.Compare(x.TS, y.TS))
	}))
	line("neighs", "ifindex, dst, ts", measureSorted(t, dir, "neighs", func(x, y neighRow) int {
		return cmp.Or(cmp.Compare(x.Index, y.Index), bytes.Compare(x.Dst, y.Dst), cmp.Compare(x.TS, y.TS))
	}))
	t.Log(b.String())
}

type sortResult struct {
	orig, asis, sorted int64
	minGain, maxGain   float64
}

// measureSorted rewrites a table's hour files as is and sorted by less.
func measureSorted[T any](t *testing.T, dir, table string, less func(x, y T) int) sortResult {
	hourRE := regexp.MustCompile(`^\d\d\.parquet$`)
	var files []string
	for _, td := range TableDirs(dir, table) {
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
	tmp := t.TempDir()
	r := sortResult{minGain: 1}
	for i, f := range files {
		rs, err := readAllRows[T](f)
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
		slices.SortStableFunc(rs, less)
		if err := writeFile(s, rs); err != nil {
			t.Fatal(err)
		}
		na, nb := fileSize(t, a, map[string]int64{}), fileSize(t, s, map[string]int64{})
		r.orig += st.Size()
		r.asis += na
		r.sorted += nb
		if len(rs) > 1000 {
			g := 1 - float64(nb)/float64(na)
			r.minGain, r.maxGain = min(r.minGain, g), max(r.maxGain, g)
		}
		os.Remove(a)
		os.Remove(s)
	}
	if r.minGain > r.maxGain {
		r.minGain = 0
	}
	return r
}

// TestLayoutSortCost measures the CPU of sorting a table: each hour file's
// rows split into 12 flush parts (5 min), then written and compacted as
// clifrd does today (parts in sample order, concatenated) and sorted (each
// part sorted, then a k-way merge into the hour file). Opt-in:
//
//	CLIFR_LAYOUT_DIR=/var/lib/clifr go test ./internal/pqstore -run LayoutSortCost -v
func TestLayoutSortCost(t *testing.T) {
	dir := os.Getenv("CLIFR_LAYOUT_DIR")
	if dir == "" {
		t.Skip("set CLIFR_LAYOUT_DIR to a data directory")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n%-14s %5s %10s %12s %12s %12s %9s\n", "table", "hours", "rows/h", "today ms/h", "sorted ms/h", "extra ms/h", "extra")
	line := func(table string, c sortCost) {
		h := float64(c.hours)
		fmt.Fprintf(&b, "%-14s %5d %10.0f %12.1f %12.1f %12.1f %8.0f%% %9.2f\n", table, c.hours, float64(c.rows)/h,
			c.plain.Seconds()*1000/h, c.sorted.Seconds()*1000/h, (c.sorted-c.plain).Seconds()*1000/h,
			100*(c.sorted.Seconds()/c.plain.Seconds()-1), c.sort.Seconds()*1000/h)
	}
	line("proc_samples", measureSortCost(t, dir, "proc_samples", func(x, y procSampleRow) int { return cmpProcSample(&x, &y) }))
	line("cpu_samples", measureSortCost(t, dir, "cpu_samples", func(x, y cpuRow) int {
		return cmp.Or(cmp.Compare(x.CPU, y.CPU), cmp.Compare(x.TS, y.TS))
	}))
	line("processes", measureSortCost(t, dir, "processes", func(x, y processRow) int { return cmp.Compare(x.ID, y.ID) }))
	line("sys_samples", measureSortCost(t, dir, "sys_samples", func(x, y sysRow) int { return cmp.Compare(x.TS, y.TS) }))
	line("net_counters", measureSortCost(t, dir, "net_counters", func(x, y netCounterRow) int {
		return cmp.Or(cmp.Compare(x.Section, y.Section), cmp.Compare(x.Name, y.Name), cmp.Compare(x.TS, y.TS))
	}))
	line("links", measureSortCost(t, dir, "links", func(x, y linkRow) int {
		return cmp.Or(cmp.Compare(x.Index, y.Index), cmp.Compare(x.TS, y.TS))
	}))
	line("fds_held", measureSortCost(t, dir, "fds_held", func(x, y heldRow) int {
		return cmp.Or(cmp.Compare(x.PID, y.PID), cmp.Compare(x.StartTime, y.StartTime), cmp.Compare(x.FD, y.FD), cmp.Compare(x.FirstSeen, y.FirstSeen))
	}))
	line("units", measureSortCost(t, dir, "units", func(x, y unitRow) int {
		return cmp.Or(cmp.Compare(x.Name, y.Name), cmp.Compare(x.TS, y.TS))
	}))
	t.Log(b.String())
}

type sortCost struct {
	hours, rows         int
	plain, sorted, sort time.Duration
}

func cpuNow() time.Duration {
	var ru unix.Rusage
	unix.Getrusage(unix.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

func measureSortCost[T any](t *testing.T, dir, table string, less func(x, y T) int) sortCost {
	hourRE := regexp.MustCompile(`^\d\d\.parquet$`)
	var files []string
	for _, td := range TableDirs(dir, table) {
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
	tmp := t.TempDir()
	var c sortCost
	const nparts = 12
	for _, f := range files {
		rs, err := readAllRows[T](f)
		if err != nil {
			t.Fatal(err)
		}
		c.hours++
		c.rows += len(rs)
		split := func() [][]T {
			var out [][]T
			for i := range nparts {
				out = append(out, slices.Clone(rs[i*len(rs)/nparts:(i+1)*len(rs)/nparts]))
			}
			return out
		}
		// Today: parts in sample order, concatenated.
		ps := split()
		runtime.GC()
		t0 := cpuNow()
		var names []string
		for i, p := range ps {
			n := filepath.Join(tmp, fmt.Sprintf("p%02d.parquet", i))
			if err := writeFile(n, p); err != nil {
				t.Fatal(err)
			}
			names = append(names, n)
		}
		if err := merge[T](names, filepath.Join(tmp, "out.parquet")); err != nil {
			t.Fatal(err)
		}
		c.plain += cpuNow() - t0
		// Sorted: each part sorted, then a k-way merge.
		ps = split()
		runtime.GC()
		t0 = cpuNow()
		for i, p := range ps {
			s0 := cpuNow()
			slices.SortStableFunc(p, less)
			c.sort += cpuNow() - s0
			if err := writeRows(names[i], func(w *parquet.GenericWriter[T]) error {
				return (&groupWriter[T]{w: w}).write(p)
			}, partPages); err != nil {
				t.Fatal(err)
			}
		}
		if err := testKmerge(names, filepath.Join(tmp, "out.parquet"), less); err != nil {
			t.Fatal(err)
		}
		c.sorted += cpuNow() - t0
	}
	return c
}

// testKmerge is a generic k-way merge of sorted parts (each read whole).
func testKmerge[T any](parts []string, out string, less func(x, y T) int) error {
	srcs := make([][]T, len(parts))
	for i, p := range parts {
		rs, err := readAllRows[T](p)
		if err != nil {
			return err
		}
		srcs[i] = rs
	}
	h := &testHeap[T]{less: less}
	for i, s := range srcs {
		if len(s) > 0 {
			h.items = append(h.items, testItem{src: i})
		}
	}
	h.srcs = srcs
	heap.Init(h)
	buf := make([]T, 0, 4096)
	return writeRows(out, func(w *parquet.GenericWriter[T]) error {
		g := &groupWriter[T]{w: w}
		for h.Len() > 0 {
			it := &h.items[0]
			buf = append(buf, srcs[it.src][it.i])
			it.i++
			if it.i == len(srcs[it.src]) {
				heap.Pop(h)
			} else {
				heap.Fix(h, 0)
			}
			if len(buf) == cap(buf) {
				if err := g.write(buf); err != nil {
					return err
				}
				buf = buf[:0]
			}
		}
		return g.write(buf)
	})
}

type testItem struct{ src, i int }

type testHeap[T any] struct {
	items []testItem
	srcs  [][]T
	less  func(x, y T) int
}

func (h *testHeap[T]) Len() int { return len(h.items) }
func (h *testHeap[T]) Less(i, j int) bool {
	a, b := h.items[i], h.items[j]
	if c := h.less(h.srcs[a.src][a.i], h.srcs[b.src][b.i]); c != 0 {
		return c < 0
	}
	return a.src < b.src
}
func (h *testHeap[T]) Swap(i, j int) { h.items[i], h.items[j] = h.items[j], h.items[i] }
func (h *testHeap[T]) Push(x any)    { h.items = append(h.items, x.(testItem)) }
func (h *testHeap[T]) Pop() any {
	x := h.items[len(h.items)-1]
	h.items = h.items[:len(h.items)-1]
	return x
}
