package pqstore

import (
	"cmp"
	"container/heap"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/parquet-go/parquet-go"
)

// proc_samples files are sorted by (proc_id, ts) since 2026-11-30: in sample
// order a column's neighbouring values belong to different processes and
// zstd cannot see that most of them repeat the same process's previous row
// (desktop recording, parquet-go: 28.2 -> 15.0 bytes a row). The order is
// recorded in each row group's sorting columns; older files have none and are
// read as before (readers never relied on the order inside a file).
var procSampleSorting = parquet.SortingWriterConfig(parquet.SortingColumns(
	parquet.Ascending("proc_id"), parquet.Ascending("ts")))

func cmpProcSample(a, b *procSampleRow) int {
	return cmp.Or(cmp.Compare(a.ProcID, b.ProcID), cmp.Compare(a.TS, b.TS))
}

// mergeFanIn bounds the parts a compaction reads at once: each open reader
// holds a decoded page per column. More parts are merged in passes.
const mergeFanIn = 16

// mergeBufRows is each part's read buffer in a merge (rows).
const mergeBufRows = 256

// partPages: the page size of flush parts and merge passes, which a
// compaction reads all at once (a reader holds a decoded page per column).
// The hour file keeps parquet-go's default (256 KiB): parts are temporary.
var partPages = parquet.PageBufferSize(16 << 10)

// writeProcSamples sorts the flush's rows by (proc_id, ts) and writes them.
// The index is rebuilt: a failed flush keeps the buffer for the next one.
func writeProcSamples(path string, k *keyed[procSampleRow]) error {
	slices.SortStableFunc(k.rows, func(a, b procSampleRow) int { return cmpProcSample(&a, &b) })
	if k.idx != nil {
		for i := range k.rows {
			k.idx[[2]int64{k.rows[i].ProcID, k.rows[i].TS}] = i
		}
	}
	rows := k.rows
	return writeRows(path, func(w *parquet.GenericWriter[procSampleRow]) error {
		g := &groupWriter[procSampleRow]{w: w}
		for len(rows) > 0 {
			n := min(len(rows), chunkRows)
			if err := g.write(rows[:n]); err != nil {
				return err
			}
			rows = rows[n:]
		}
		return nil
	}, procSampleSorting, partPages)
}

// mergeProcSamples compacts proc_samples parts into out keeping the order:
// a k-way merge by (proc_id, ts), at most mergeFanIn parts at once. A part
// without the order (written before 2026-11-30) makes it a plain
// concatenation, unsorted, as before.
func mergeProcSamples(parts []string, out string) error {
	for _, p := range parts {
		ok, err := procSamplesSorted(p)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if !ok {
			return merge[procSampleRow](parts, out)
		}
	}
	var tmps []string
	defer func() {
		for _, t := range tmps {
			os.Remove(t)
		}
	}()
	for len(parts) > mergeFanIn {
		var next []string
		for i := 0; i < len(parts); i += mergeFanIn {
			group := parts[i:min(i+mergeFanIn, len(parts))]
			if len(group) == 1 {
				next = append(next, group[0])
				continue
			}
			t := fmt.Sprintf("%s.m%d.tmp", out, len(tmps))
			tmps = append(tmps, t)
			if err := kmergeFile(group, t, false); err != nil {
				return err
			}
			next = append(next, t)
		}
		parts = next
	}
	return kmergeFile(parts, out, true)
}

// procSamplesSorted: every row group of the file is sorted by (proc_id, ts).
func procSamplesSorted(path string) (bool, error) {
	if err := CheckFile(path); err != nil {
		return false, err
	}
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return false, err
	}
	pf, err := parquet.OpenFile(f, st.Size(), parquet.SkipPageIndex(true), parquet.SkipBloomFilters(true))
	if err != nil {
		return false, err
	}
	for _, rg := range pf.Metadata().RowGroups {
		sc := rg.SortingColumns
		if len(sc) < 2 || sc[0].Descending || sc[1].Descending ||
			pf.Schema().Columns()[sc[0].ColumnIdx][0] != "proc_id" ||
			pf.Schema().Columns()[sc[1].ColumnIdx][0] != "ts" {
			return false, nil
		}
	}
	return true, nil
}

// kmergeFile writes the k-way merge of sorted parts to out: atomically and
// durably for the hour file, plainly for a pass's temporary file.
func kmergeFile(parts []string, out string, durable bool) (err error) {
	tmp := out
	if durable {
		tmp = out + ".tmp"
	}
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	opts := append(slices.Clip(writerOptions), procSampleSorting)
	if !durable {
		opts = append(opts, partPages)
	}
	w := parquet.NewGenericWriter[procSampleRow](f, opts...)
	err = kmerge(parts, &groupWriter[procSampleRow]{w: w})
	err = errors.Join(err, w.Close())
	if durable {
		err = errors.Join(err, f.Sync())
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if !durable {
		return nil
	}
	return replaceDurable(tmp, out) // durable before compact deletes the parts
}

// mergeSrc is one part being merged: its reader and the rows read ahead.
type mergeSrc struct {
	path string
	f    *os.File
	r    *parquet.GenericReader[procSampleRow]
	buf  []procSampleRow
	i, n int
	eof  bool
}

// fill reads the next rows; false at the end of the part.
func (m *mergeSrc) fill() (bool, error) {
	for m.i >= m.n {
		if m.eof {
			return false, nil
		}
		var err error
		if rerr := readSafely(m.path, func() error {
			m.n, err = m.r.Read(m.buf)
			return nil
		}); rerr != nil {
			return false, rerr
		}
		m.i = 0
		if errors.Is(err, io.EOF) {
			m.eof = true
		} else if err != nil {
			return false, fmt.Errorf("%s: %w", m.path, err)
		}
	}
	return true, nil
}

type mergeHeap []*mergeSrc

func (h mergeHeap) Len() int { return len(h) }
func (h mergeHeap) Less(i, j int) bool {
	if c := cmpProcSample(&h[i].buf[h[i].i], &h[j].buf[h[j].i]); c != 0 {
		return c < 0
	}
	return h[i].path < h[j].path // stable across parts: the earlier part first
}
func (h mergeHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *mergeHeap) Push(x any)   { *h = append(*h, x.(*mergeSrc)) }
func (h *mergeHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

func kmerge(parts []string, w *groupWriter[procSampleRow]) error {
	var srcs []*mergeSrc
	defer func() {
		for _, m := range srcs {
			if m.r != nil {
				m.r.Close()
			}
			m.f.Close()
		}
	}()
	var h mergeHeap
	for _, p := range parts {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		m := &mergeSrc{path: p, f: f, buf: make([]procSampleRow, mergeBufRows)}
		srcs = append(srcs, m)
		if m.r, err = newReader[procSampleRow](f); err != nil {
			return err
		}
		ok, err := m.fill()
		if err != nil {
			return err
		}
		if ok {
			h = append(h, m)
		}
	}
	heap.Init(&h)
	out := make([]procSampleRow, 0, 4096)
	for h.Len() > 0 {
		m := h[0]
		out = append(out, m.buf[m.i])
		m.i++
		ok, err := m.fill()
		if err != nil {
			return err
		}
		if ok {
			heap.Fix(&h, 0)
		} else {
			heap.Pop(&h)
		}
		if len(out) == cap(out) {
			if err := w.write(out); err != nil {
				return err
			}
			out = out[:0]
		}
	}
	if len(out) > 0 {
		return w.write(out)
	}
	return nil
}
