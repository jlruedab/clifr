package pqstore

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// randProcSamples: n rows of procs processes at random times, in random order.
func randProcSamples(rng *rand.Rand, n, procs int, base int64) []procSampleRow {
	rows := make([]procSampleRow, n)
	for i := range rows {
		rows[i] = procSampleRow{ProcID: int64(rng.IntN(procs)), TS: base + int64(rng.IntN(3_600_000)),
			CPUTicks: rng.Int64N(1000), RSSKB: rng.Int64N(1 << 20), State: "S", Wchan: "0"}
	}
	return rows
}

func sortedCopy(rows []procSampleRow) []procSampleRow {
	c := slices.Clone(rows)
	slices.SortFunc(c, func(a, b procSampleRow) int {
		if r := cmpProcSample(&a, &b); r != 0 {
			return r
		}
		return int(a.CPUTicks - b.CPUTicks)
	})
	return c
}

// checkSorted: the file is marked sorted, its rows are in order and are the
// rows wanted (as a multiset).
func checkSorted(t *testing.T, path string, want []procSampleRow) {
	t.Helper()
	ok, err := procSamplesSorted(path)
	if err != nil || !ok {
		t.Fatalf("%s: sorted %v, %v", path, ok, err)
	}
	got, err := readAllRows[procSampleRow](path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.IsSortedFunc(got, func(a, b procSampleRow) int { return cmpProcSample(&a, &b) }) {
		t.Fatalf("%s: rows not in (proc_id, ts) order", path)
	}
	if !slices.Equal(sortedCopy(got), sortedCopy(want)) {
		t.Fatalf("%s: %d rows, want %d (or other values)", path, len(got), len(want))
	}
}

func TestWriteProcSamplesSorted(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	var k keyed[procSampleRow]
	for _, r := range randProcSamples(rng, 5000, 300, 0) {
		k.put([2]int64{r.ProcID, r.TS}, r)
	}
	want := slices.Clone(k.rows)
	p := filepath.Join(t.TempDir(), "x.parquet")
	if err := writeProcSamples(p, &k); err != nil {
		t.Fatal(err)
	}
	checkSorted(t, p, want)
	// The index follows the sorted rows (a failed flush keeps them).
	for key, i := range k.idx {
		if r := k.rows[i]; r.ProcID != key[0] || r.TS != key[1] {
			t.Fatalf("index %v -> row %d (%d, %d)", key, i, r.ProcID, r.TS)
		}
	}
}

func TestMergeProcSamples(t *testing.T) {
	for _, nparts := range []int{1, 3, mergeFanIn, mergeFanIn + 1, 3*mergeFanIn + 5} {
		t.Run(fmt.Sprint(nparts), func(t *testing.T) {
			dir := t.TempDir()
			rng := rand.New(rand.NewPCG(uint64(nparts), 7))
			var parts []string
			var all []procSampleRow
			for i := range nparts {
				rows := randProcSamples(rng, rng.IntN(700), 50, 0) // some parts empty of rows
				all = append(all, rows...)
				var k keyed[procSampleRow]
				for _, r := range rows {
					k.rows = append(k.rows, r) // duplicates of (proc_id, ts) across and within parts kept
				}
				p := filepath.Join(dir, fmt.Sprintf("10-%02d.parquet", i))
				if err := writeProcSamples(p, &k); err != nil {
					t.Fatal(err)
				}
				parts = append(parts, p)
			}
			out := filepath.Join(dir, "10.parquet")
			if err := mergeProcSamples(parts, out); err != nil {
				t.Fatal(err)
			}
			checkSorted(t, out, all)
			left, _ := filepath.Glob(filepath.Join(dir, "*.tmp"))
			if len(left) > 0 {
				t.Errorf("temporary files left: %v", left)
			}
		})
	}
}

// A part written before the files were sorted makes compaction a plain
// concatenation, not marked sorted.
func TestMergeProcSamplesUnsortedPart(t *testing.T) {
	dir := t.TempDir()
	rng := rand.New(rand.NewPCG(3, 4))
	old := randProcSamples(rng, 500, 40, 0)
	newer := randProcSamples(rng, 500, 40, 0)
	pOld, pNew := filepath.Join(dir, "10-00.parquet"), filepath.Join(dir, "10-05.parquet")
	if err := writeFile(pOld, old); err != nil {
		t.Fatal(err)
	}
	if err := writeProcSamples(pNew, &keyed[procSampleRow]{rows: slices.Clone(newer)}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := procSamplesSorted(pOld); ok {
		t.Fatal("a file written by writeFile is marked sorted")
	}
	out := filepath.Join(dir, "10.parquet")
	if err := mergeProcSamples([]string{pOld, pNew}, out); err != nil {
		t.Fatal(err)
	}
	if ok, _ := procSamplesSorted(out); ok {
		t.Error("merge of an unsorted part marked sorted")
	}
	got, _ := readAllRows[procSampleRow](out)
	if !slices.Equal(sortedCopy(got), sortedCopy(append(old, newer...))) {
		t.Errorf("%d rows, want %d", len(got), len(old)+len(newer))
	}
}

// peakHeap runs fn and returns the highest HeapInuse seen above the start.
func peakHeap(fn func() error) (uint64, error) {
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	base := ms.HeapInuse
	var peak atomic.Uint64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var m runtime.MemStats
		for {
			runtime.ReadMemStats(&m)
			if m.HeapInuse > base && m.HeapInuse-base > peak.Load() {
				peak.Store(m.HeapInuse - base)
			}
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	err := fn()
	close(stop)
	<-done
	return peak.Load(), err
}

// A flood-sized hour (CLIFR_FLOOD_ROWS rows in 12 parts; default 1.2 M,
// 10,000 processes at 30 s samples): the k-way merge's peak heap against
// the concatenation's (compaction OOM-killed clifrd once, rowgroup.go).
func TestMergeProcSamplesHeap(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	total := 1_200_000
	if v := os.Getenv("CLIFR_FLOOD_ROWS"); v != "" {
		fmt.Sscan(v, &total)
	}
	dir := t.TempDir()
	rng := rand.New(rand.NewPCG(5, 6))
	var parts []string
	for i := range 12 {
		k := keyed[procSampleRow]{rows: randProcSamples(rng, total/12, 10_000, 0)}
		p := filepath.Join(dir, fmt.Sprintf("10-%02d.parquet", i*5))
		if err := writeProcSamples(p, &k); err != nil {
			t.Fatal(err)
		}
		parts = append(parts, p)
	}
	old, err := peakHeap(func() error { return merge[procSampleRow](parts, filepath.Join(dir, "a.parquet")) })
	if err != nil {
		t.Fatal(err)
	}
	neu, err := peakHeap(func() error { return mergeProcSamples(parts, filepath.Join(dir, "b.parquet")) })
	if err != nil {
		t.Fatal(err)
	}
	sa, _ := os.Stat(filepath.Join(dir, "a.parquet"))
	sb, _ := os.Stat(filepath.Join(dir, "b.parquet"))
	t.Logf("%d rows: concatenation peak heap %.1f MiB (%d bytes), k-way merge %.1f MiB (%d bytes)",
		total, float64(old)/(1<<20), sa.Size(), float64(neu)/(1<<20), sb.Size())
	if neu > old+old/4 {
		t.Errorf("k-way merge peak heap %d > 1.25 x concatenation's %d", neu, old)
	}
}
