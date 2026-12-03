package pqstore

import (
	"cmp"
	"fmt"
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

// TestLayoutDelta rewrites hour files with clifrd's writer, plain (today's
// encodings) and with DELTA_BINARY_PACKED on every integer column, and
// compares sizes per table and column and the CPU of writing. Opt-in:
//
//	CLIFR_LAYOUT_DIR=/var/lib/clifr go test ./internal/pqstore -run LayoutDelta -v
func TestLayoutDelta(t *testing.T) {
	dir := os.Getenv("CLIFR_LAYOUT_DIR")
	if dir == "" {
		t.Skip("set CLIFR_LAYOUT_DIR to a data directory")
	}
	var sum, cols strings.Builder
	fmt.Fprintf(&sum, "\n%-13s %-17s %9s %9s %7s %11s %11s\n", "table", "order", "plain MiB", "delta MiB", "gain", "write plain", "write delta")
	run := func(table, order string, r deltaResult) {
		fmt.Fprintf(&sum, "%-13s %-17s %9.2f %9.2f %6.1f%% %8.1f ms %8.1f ms\n", table, order,
			float64(r.plain)/(1<<20), float64(r.delta)/(1<<20), 100*(1-float64(r.delta)/float64(r.plain)),
			r.cpuPlain.Seconds()*1000/float64(r.hours), r.cpuDelta.Seconds()*1000/float64(r.hours))
		if !r.showCols {
			return
		}
		names := make([]string, 0, len(r.colPlain))
		for c := range r.colPlain {
			names = append(names, c)
		}
		sort.Slice(names, func(i, j int) bool { return r.colPlain[names[i]] > r.colPlain[names[j]] })
		fmt.Fprintf(&cols, "\n%s (%s), columns: plain, delta bytes\n", table, order)
		for _, c := range names {
			p, d := r.colPlain[c], r.colDelta[c]
			if p < 20000 && d < 20000 {
				continue
			}
			fmt.Fprintf(&cols, "  %-26s %10d %10d %6.1f%%\n", c, p, d, 100*(1-float64(d)/float64(max(p, 1))))
		}
	}
	conv := func(x procSampleRow) procSampleRowDelta { return procSampleRowDelta(x) }
	run("proc_samples", "proc_id, ts", measureDelta(t, dir, "proc_samples", func(x, y procSampleRow) int { return cmpProcSample(&x, &y) }, conv, true))
	run("cpu_samples", "sample order", measureDelta(t, dir, "cpu_samples", nil, func(x cpuRow) cpuRowDelta { return cpuRowDelta(x) }, false))
	run("cpu_samples", "cpu, ts", measureDelta(t, dir, "cpu_samples", func(x, y cpuRow) int {
		return cmp.Or(cmp.Compare(x.CPU, y.CPU), cmp.Compare(x.TS, y.TS))
	}, func(x cpuRow) cpuRowDelta { return cpuRowDelta(x) }, true))
	run("sys_samples", "sample order", measureDelta(t, dir, "sys_samples", nil, func(x sysRow) sysRowDelta { return sysRowDelta(x) }, true))
	run("net_counters", "sample order", measureDelta(t, dir, "net_counters", nil, func(x netCounterRow) netCounterRowDelta { return netCounterRowDelta(x) }, false))
	run("net_counters", "section, name, ts", measureDelta(t, dir, "net_counters", func(x, y netCounterRow) int {
		return cmp.Or(cmp.Compare(x.Section, y.Section), cmp.Compare(x.Name, y.Name), cmp.Compare(x.TS, y.TS))
	}, func(x netCounterRow) netCounterRowDelta { return netCounterRowDelta(x) }, true))
	run("links", "sample order", measureDelta(t, dir, "links", nil, func(x linkRow) linkRowDelta { return linkRowDelta(x) }, false))
	run("links", "ifindex, ts", measureDelta(t, dir, "links", func(x, y linkRow) int {
		return cmp.Or(cmp.Compare(x.Index, y.Index), cmp.Compare(x.TS, y.TS))
	}, func(x linkRow) linkRowDelta { return linkRowDelta(x) }, true))
	run("disk_samples", "sample order", measureDelta(t, dir, "disk_samples", nil, func(x diskRow) diskRowDelta { return diskRowDelta(x) }, false))
	run("disk_samples", "major, minor, ts", measureDelta(t, dir, "disk_samples", func(x, y diskRow) int {
		return cmp.Or(cmp.Compare(x.Major, y.Major), cmp.Compare(x.Minor, y.Minor), cmp.Compare(x.TS, y.TS))
	}, func(x diskRow) diskRowDelta { return diskRowDelta(x) }, false))
	t.Log(sum.String())
	t.Log(cols.String())
}

type deltaResult struct {
	hours              int
	plain, delta       int64
	cpuPlain, cpuDelta time.Duration
	colPlain, colDelta map[string]int64
	showCols           bool
}

// measureDelta rewrites a table's hour files (rows ordered by less, nil: as
// stored) plain and with delta encodings; CPU is the best of three writes.
func measureDelta[T, D any](t *testing.T, dir, table string, less func(x, y T) int, conv func(T) D, showCols bool) deltaResult {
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
	r := deltaResult{colPlain: map[string]int64{}, colDelta: map[string]int64{}, showCols: showCols}
	best := func(write func() error) time.Duration {
		var m time.Duration
		for i := range 3 {
			runtime.GC()
			t0 := cpuNow()
			if err := write(); err != nil {
				t.Fatal(err)
			}
			if d := cpuNow() - t0; i == 0 || d < m {
				m = d
			}
		}
		return m
	}
	for _, f := range files {
		rs, err := readAllRows[T](f)
		if err != nil {
			t.Fatal(err)
		}
		if less != nil {
			slices.SortStableFunc(rs, less)
		}
		ds := make([]D, len(rs))
		for i := range rs {
			ds[i] = conv(rs[i])
		}
		p, d := filepath.Join(tmp, "p.parquet"), filepath.Join(tmp, "d.parquet")
		r.cpuPlain += best(func() error { return writeFile(p, rs) })
		r.cpuDelta += best(func() error { return writeFile(d, ds) })
		r.plain += fileSize(t, p, r.colPlain)
		r.delta += fileSize(t, d, r.colDelta)
		r.hours++
	}
	return r
}
