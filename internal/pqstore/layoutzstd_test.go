package pqstore

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/format"
)

// levelCodec is zstdCodec at another level (a test copy, no encoder pool).
type levelCodec struct{ e *zstd.Encoder }

func (c *levelCodec) String() string                            { return "ZSTD" }
func (c *levelCodec) CompressionCodec() format.CompressionCodec { return format.Zstd }
func (c *levelCodec) Encode(dst, src []byte) ([]byte, error)    { return c.e.EncodeAll(src, dst[:0]), nil }
func (c *levelCodec) Decode(dst, src []byte) ([]byte, error)    { return parquet.Zstd.Decode(dst, src) }

// TestLayoutZstd compacts every table's hour files again (each file through
// the table's compactor, as clifrd compacts) with zstd at each of
// klauspost's levels and compares sizes and CPU. Opt-in:
//
//	CLIFR_LAYOUT_DIR=/var/lib/clifr go test ./internal/pqstore -run LayoutZstd -v
func TestLayoutZstd(t *testing.T) {
	dir := os.Getenv("CLIFR_LAYOUT_DIR")
	if dir == "" {
		t.Skip("set CLIFR_LAYOUT_DIR to a data directory")
	}
	levels := []zstd.EncoderLevel{zstd.SpeedFastest, zstd.SpeedDefault, zstd.SpeedBetterCompression, zstd.SpeedBestCompression}
	saved := writerOptions[0]
	defer func() { writerOptions[0] = saved }()
	hourRE := regexp.MustCompile(`^\d\d(-\d\d(-\d+)?)?\.parquet$`) // hour files and flush parts
	tmp := t.TempDir()
	type res struct {
		bytes [4]int64
		cpu   [4]time.Duration
	}
	all := map[string]*res{}
	var tot res
	hours := map[string]bool{}
	for _, table := range Tables {
		groups := map[string][]string{} // day/HH: the files compacted together
		for _, td := range TableDirs(dir, table) {
			days, _ := os.ReadDir(td)
			for _, d := range days {
				if !d.IsDir() || d.Name() == "open" {
					continue
				}
				hs, _ := os.ReadDir(filepath.Join(td, d.Name()))
				for _, h := range hs {
					if hourRE.MatchString(h.Name()) {
						k := d.Name() + "/" + h.Name()[:2]
						groups[k] = append(groups[k], filepath.Join(td, d.Name(), h.Name()))
						hours[k] = true
					}
				}
			}
		}
		var files [][]string
		for _, g := range groups {
			files = append(files, g)
		}
		if len(files) == 0 {
			continue
		}
		r := &res{}
		all[table] = r
		codecs := make([]parquet.WriterOption, len(levels))
		for li, lv := range levels {
			e, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(lv),
				zstd.WithWindowSize(1<<20), zstd.WithZeroFrames(true), zstd.WithEncoderCRC(true))
			if err != nil {
				t.Fatal(err)
			}
			codecs[li] = parquet.Compression(&levelCodec{e: e})
		}
		out := filepath.Join(tmp, "out.parquet")
		for _, f := range files {
			var best [4]time.Duration
			for rep := range 3 { // levels interleaved, best of three each
				for li := range levels {
					writerOptions[0] = codecs[li]
					runtime.GC()
					t0 := cpuNow()
					if err := compactors[table](f, out); err != nil {
						t.Fatalf("%s: %v", f, err)
					}
					if d := cpuNow() - t0; rep == 0 || d < best[li] {
						best[li] = d
					}
					if rep == 0 {
						st, _ := os.Stat(out)
						r.bytes[li] += st.Size()
					}
				}
			}
			for li := range levels {
				r.cpu[li] += best[li]
			}
		}
		for li := range levels {
			tot.bytes[li] += r.bytes[li]
			tot.cpu[li] += r.cpu[li]
		}
	}
	names := make([]string, 0, len(all))
	for n := range all {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool { return all[names[i]].bytes[1] > all[names[j]].bytes[1] })
	nh := float64(len(hours))
	var b strings.Builder
	fmt.Fprintf(&b, "\n%d hours. MiB (change against SpeedDefault), compaction CPU ms per hour of data\n", len(hours))
	fmt.Fprintf(&b, "%-17s %16s %9s %16s %16s | %8s %8s %8s %8s\n", "table", "fastest", "default", "better", "best", "fastest", "default", "better", "best")
	row := func(n string, r *res) {
		fmt.Fprintf(&b, "%-17s", n)
		for li := range 4 {
			mb := float64(r.bytes[li]) / (1 << 20)
			if li == 1 {
				fmt.Fprintf(&b, " %9.2f", mb)
			} else {
				fmt.Fprintf(&b, " %7.2f (%+5.1f%%)", mb, 100*(float64(r.bytes[li])/float64(r.bytes[1])-1))
			}
		}
		fmt.Fprintf(&b, " |")
		for li := range 4 {
			fmt.Fprintf(&b, " %8.1f", r.cpu[li].Seconds()*1000/nh)
		}
		fmt.Fprintln(&b)
	}
	for _, n := range names {
		if all[n].bytes[1] > layoutMinBytes {
			row(n, all[n])
		}
	}
	row("ALL TABLES", &tot)
	t.Log(b.String())
}

// TestZstdEncoderMemory: the live heap an encoder keeps at each level after
// compressing pages of a real file (clifrd keeps up to 4). Opt-in, with
// CLIFR_LAYOUT_DIR.
func TestZstdEncoderMemory(t *testing.T) {
	dir := os.Getenv("CLIFR_LAYOUT_DIR")
	if dir == "" {
		t.Skip("set CLIFR_LAYOUT_DIR to a data directory")
	}
	var page []byte
	filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() && strings.HasSuffix(p, ".parquet") && len(page) < 256<<10 {
			b, _ := os.ReadFile(p)
			page = append(page, b...)
		}
		return nil
	})
	page = page[:min(len(page), 256<<10)]
	for _, lv := range []zstd.EncoderLevel{zstd.SpeedFastest, zstd.SpeedDefault, zstd.SpeedBetterCompression, zstd.SpeedBestCompression} {
		var m0, m1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m0)
		e, _ := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(lv),
			zstd.WithWindowSize(1<<20), zstd.WithZeroFrames(true), zstd.WithEncoderCRC(true))
		var dst []byte
		for range 4 {
			dst = e.EncodeAll(page, dst[:0])
		}
		runtime.GC()
		runtime.ReadMemStats(&m1)
		t.Logf("%-24v live heap kept %6.2f MiB, allocated %7.2f MiB for 4 pages of %d KiB", lv,
			float64(int64(m1.HeapAlloc)-int64(m0.HeapAlloc))/(1<<20), float64(m1.TotalAlloc-m0.TotalAlloc)/(1<<20), len(page)>>10)
		runtime.KeepAlive(e)
	}
}

// layoutMinBytes: tables smaller than this are left out of TestLayoutZstd's table.
var layoutMinBytes = func() int64 {
	if os.Getenv("CLIFR_LAYOUT_ALL") != "" {
		return 0
	}
	return 256 << 10
}()
