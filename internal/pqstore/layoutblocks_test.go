package pqstore

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
)

// TestLayoutBlocks measures merging N consecutive recorded hours of each
// table into one file instead of one file an hour: bytes, and the CPU of the
// merges. Hours are taken in order whatever the gaps between them (a desktop
// that is off at night stands for one that is not); only groups of N whole
// hours count, for every N the same hours. Opt-in (a measurement):
//
//	CLIFR_LAYOUT_DIR=/copy/of/clifr go test ./internal/pqstore -run LayoutBlocks -v
func TestLayoutBlocks(t *testing.T) {
	dir := os.Getenv("CLIFR_LAYOUT_DIR")
	if dir == "" {
		t.Skip("set CLIFR_LAYOUT_DIR to a data directory")
	}
	blocks := []int{1, 2, 4, 8, 24}
	cpu := func() float64 {
		var ru syscall.Rusage
		syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
		return float64(ru.Utime.Sec+ru.Stime.Sec) + float64(ru.Utime.Usec+ru.Stime.Usec)/1e6
	}
	type row struct {
		table string
		size  []int64
		cpu   []float64
	}
	var all []row
	tmp := t.TempDir()
	var hours int
	for _, table := range Tables {
		files, _ := filepath.Glob(filepath.Join(dir, Dir(table), "*-*-*", "[0-9][0-9].parquet"))
		sort.Strings(files)
		n := len(files) / 24 * 24
		if n == 0 {
			t.Logf("%s: %d hour files, left out", table, len(files))
			continue
		}
		files, hours = files[:n], n
		r := row{table: table}
		for _, b := range blocks {
			var size int64
			c0 := cpu()
			for i := 0; i < n; i += b {
				out := filepath.Join(tmp, "out.parquet")
				if err := compactors[table](files[i:i+b], out); err != nil {
					t.Fatalf("%s: %v", table, err)
				}
				fi, err := os.Stat(out)
				if err != nil {
					t.Fatal(err)
				}
				size += fi.Size()
			}
			r.size, r.cpu = append(r.size, size), append(r.cpu, cpu()-c0)
		}
		all = append(all, r)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].size[0] > all[j].size[0] })
	var sb strings.Builder
	fmt.Fprintf(&sb, "%d hours; KiB (and %% of hourly, CPU ms) per block length\n%-17s", hours, "table")
	for _, b := range blocks {
		fmt.Fprintf(&sb, "%20s", fmt.Sprintf("%dh", b))
	}
	tot, totCPU := make([]int64, len(blocks)), make([]float64, len(blocks))
	line := func(name string, size []int64, cpu []float64) {
		fmt.Fprintf(&sb, "\n%-17s", name)
		for i := range blocks {
			fmt.Fprintf(&sb, "%8.0f %4.0f%% %5.0f", float64(size[i])/1024, 100*float64(size[i])/float64(max(size[0], 1)), cpu[i]*1000)
		}
	}
	for _, r := range all {
		line(r.table, r.size, r.cpu)
		for i := range blocks {
			tot[i] += r.size[i]
			totCPU[i] += r.cpu[i]
		}
	}
	line("total", tot, totCPU)
	t.Log("\n" + sb.String())
}
