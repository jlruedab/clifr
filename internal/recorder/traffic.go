package recorder

import (
	"fmt"
	"time"

	"clifr/internal/bpftcp"
	"clifr/internal/rtnl"
	"clifr/internal/sockdiag"
	"clifr/internal/store"
)

// TCP traffic per process and device, and per address pair (schema 21:
// proc_net and net_pairs, for nethogs and iftop).
//
// The kernel counts every TCP socket's bytes and segments (struct tcp_info).
// At every process sample one sock_diag walk (sockdiag.DumpTraffic) reads the
// counters of the host's open connections; a connection that closes between
// two reads brings its final counters with its close event (eBPF). What a
// connection counted since it was last read goes to its owner (tcp_conns'
// PID and start time) and to the device its traffic leaves by, asked once per
// address pair from the kernel's routing (rtnl.RouteOIF). Rows are the sums
// of one sample interval, only where something moved, so a window's traffic
// is the sum of its rows and an idle process costs nothing.
//
// A connection born in this run counts from zero; one already open (adopted
// from a keyframe) from its first read, so bytes from before the run are not
// put in the first interval. Other network namespaces are not counted: their
// devices are not the host's, and sock_diag lists only clifrd's own.

// trafficSampleCost is what reading the counters may cost a sample on
// average: a read walks the kernel's whole connection table (about 0.6 us a
// socket: 30 ms with 40,000 connections), so once trafficSlowReads in a row
// took over trafficSpaceFrom the reads are spaced out to that average, at
// most trafficMaxSkip samples skipped between two. One slow read says nothing
// about the table: on an idle desktop 1 in 8 took 20-38 ms (a CPU at a low
// clock, a preemption), and each cost the next samples their read. trafficSpaceFrom is above the
// walk's fixed cost (7-10 ms with no connections on a 64 GB machine: the
// table is sized by memory), so an idle host reads at every sample. A
// connection's final counters still come with its close, so totals stay
// exact; only a long-lived connection's traffic is put in coarser intervals
// (recorder_stats tcp_traffic_reads says which samples read: clifr nethogs
// prints a header when its intervals are shorter). Keyframes read the
// counters anyway (their dump asks for tcp_info), and verify checkpoints and
// a running nethogs capture read at every sample.
const (
	trafficSampleCost = 10 * time.Millisecond
	trafficSpaceFrom  = 15 * time.Millisecond
	trafficMaxSkip    = 9
	trafficSlowReads  = 3
)

// trafficReadBudget bounds one read of the counters (a socket dump walks the
// kernel's whole connection table: 47-65 ms with 43,000 sockets, 0.2-0.8 s with
// 290,000). Connections a cut read leaves out keep their last counters: their
// traffic is put in a later interval (a later read, or their close).
const trafficReadBudget = 150 * time.Millisecond

// routeTTL: how long a device found for an address pair is used for new
// connections (a connection keeps the device it was first given, as nethogs
// does); routeCacheMax bounds the cache.
const (
	routeTTL      = time.Minute
	routeCacheMax = 4096
)

// connTraffic is a connection's counters when last read (in tconn).
type connTraffic struct {
	acked, received uint64
	segsOut, segsIn uint32
	known           bool // read at least once (or born in this run: counts from zero)
	dev             store.Name
	devKnown        bool
}

type netKey struct {
	pid    int32
	start  int64
	dev    store.Name
	family uint8
}

type pairKey struct {
	laddr, raddr store.Addr
	dev          store.Name
	family       uint8
}

type routeKey struct {
	laddr, raddr store.Addr
	family       uint8
}

type routeEntry struct {
	dev store.Name
	at  int64 // unix ms
}

// trafficSums are the traffic counted since the last sample's rows.
type trafficSums struct {
	procs  map[netKey]*[4]int64
	pairs  map[pairKey]*[4]int64
	routes map[routeKey]routeEntry
	dump   []sockdiag.Socket // reused by every read
	// cutReported: the hour of the last traffic_read_cut guard event.
	cutReported int64
	reads, cuts int64 // cumulative, for recorder_stats
	readUS      int64
	// skip: samples still to pass before the next read; every: the samples
	// skipped after each read, from the last read's duration; slow: the reads
	// in a row over trafficSpaceFrom, up to the last.
	skip, every, slow int
}

func newTrafficSums() *trafficSums {
	return &trafficSums{procs: map[netKey]*[4]int64{}, pairs: map[pairKey]*[4]int64{}, routes: map[routeKey]routeEntry{}}
}

// device returns the device c's traffic uses: the one it is bound to, else
// the kernel's route from its local to its remote address.
func (t *tcpTracker) device(c *tconn, now int64) store.Name {
	if c.traffic.devKnown {
		return c.traffic.dev
	}
	dev := c.row.IfName
	if dev == 0 {
		k := routeKey{c.row.LAddr, c.row.RAddr, c.row.Family}
		e, ok := t.traffic.routes[k]
		if !ok || now-e.at > routeTTL.Milliseconds() {
			f := int(c.row.Family)
			if oif, err := rtnl.RouteOIF(c.row.RAddr.IP(f), c.row.LAddr.IP(f)); err == nil {
				e.dev = store.NameOf(ifName(uint32(oif)))
			} else {
				e.dev = 0 // unknown (no route now): not asked again until the entry is old
			}
			e.at = now
			if len(t.traffic.routes) >= routeCacheMax {
				clear(t.traffic.routes)
			}
			t.traffic.routes[k] = e
		}
		dev = e.dev
	}
	c.traffic.dev, c.traffic.devKnown = dev, true
	return dev
}

// countTraffic puts what c counted since its last read in the sums: v are
// its counters now. A connection seen for the first time counts from zero if
// it was born in this run, else from now.
func (t *tcpTracker) countTraffic(c *tconn, v bpftcp.Traffic, now int64) {
	if c.row.NetNS != 0 || c.row.Family == 0 || t.traffic == nil {
		return
	}
	p := &c.traffic
	if !p.known {
		p.known = true
		if !c.born {
			p.acked, p.received, p.segsOut, p.segsIn = v.BytesAcked, v.BytesReceived, v.SegsOut, v.SegsIn
			return
		}
	}
	if v.BytesAcked < p.acked || v.BytesReceived < p.received {
		// Not the socket read before (a sock pointer or inode reused): start over.
		p.acked, p.received, p.segsOut, p.segsIn = v.BytesAcked, v.BytesReceived, v.SegsOut, v.SegsIn
		return
	}
	d := [4]int64{int64(v.BytesAcked - p.acked), int64(v.BytesReceived - p.received),
		int64(v.SegsOut - p.segsOut), int64(v.SegsIn - p.segsIn)} // segments: uint32, wrapping
	p.acked, p.received, p.segsOut, p.segsIn = v.BytesAcked, v.BytesReceived, v.SegsOut, v.SegsIn
	if d == [4]int64{} {
		return
	}
	dev := t.device(c, now)
	add := func(s *[4]int64) {
		for i := range s {
			s[i] += d[i]
		}
	}
	// The family on the wire: an IPv6 socket's connection to a mapped IPv4
	// address sends IPv4 packets (their headers are 20 bytes shorter).
	fam := c.row.Family
	if fam == 6 && c.row.RAddr.IP(6).Is4In6() {
		fam = 4
	}
	pk := netKey{c.row.PID, c.row.StartTime, dev, fam}
	if c.row.PID == 0 {
		pk.start = 0
	}
	s := t.traffic.procs[pk]
	if s == nil {
		s = new([4]int64)
		t.traffic.procs[pk] = s
	}
	add(s)
	ak := pairKey{c.row.LAddr, c.row.RAddr, dev, fam}
	s = t.traffic.pairs[ak]
	if s == nil {
		s = new([4]int64)
		t.traffic.pairs[ak] = s
	}
	add(s)
}

// readTraffic reads the counters of the host's open TCP connections and
// counts what each moved since its last read. keyframe is the sample's
// keyframe dump (nil: none), which carries the counters: no second walk then.
// force: read even if the reads are spaced out now (verify).
func (r *Recorder) readTraffic(ts int64, keyframe []sockdiag.Socket, force bool, b *store.Batch) {
	t := r.tcp
	if t == nil || t.traffic == nil || r.sockSource != "sock_diag" {
		return
	}
	s := t.traffic
	if keyframe != nil {
		s.reads++
		s.skip = s.every
		r.countRead(ts, keyframe)
		return
	}
	if s.skip > 0 && !force {
		s.skip--
		return
	}
	t0 := time.Now()
	list, complete, err := sockdiag.DumpTraffic(t0.Add(trafficReadBudget), s.dump[:0])
	d := time.Since(t0)
	s.readUS += d.Microseconds()
	s.reads++
	s.space(d)
	if cap(list) > 4*max(len(list), 1024) {
		s.dump = nil // after a peak: do not keep it forever
	} else {
		s.dump = list
	}
	if err != nil {
		r.log.Errorf("TCP traffic: %v", err)
		return
	}
	if !complete {
		s.cuts++
		if h := ts / store.NetSnapshotMS; h != s.cutReported {
			s.cutReported = h
			b.Guard = append(b.Guard, store.GuardEvent{TS: ts, Kind: "traffic_read_cut", Detail: fmt.Sprintf(
				"TCP traffic: the read of the connections' counters stopped after %s with %d connections read; the others' traffic is counted later (at a later read or their close)",
				trafficReadBudget, len(list))})
		}
	}
	r.countRead(ts, list)
}

// space sets the samples to skip after a read that took d: none until
// trafficSlowReads reads in a row were slow.
func (s *trafficSums) space(d time.Duration) {
	if d <= trafficSpaceFrom {
		s.slow = 0
	} else {
		s.slow++
	}
	s.every = 0
	if s.slow >= trafficSlowReads {
		s.every = trafficSkip(d)
	}
	s.skip = s.every
}

// trafficSkip: the samples to skip after a read that took d, so that reads
// over trafficSpaceFrom cost a sample trafficSampleCost on average.
func trafficSkip(d time.Duration) int {
	if d <= trafficSpaceFrom {
		return 0
	}
	return min(int((d-1)/trafficSampleCost), trafficMaxSkip)
}

// countRead counts what each connection of a socket list moved since its
// last read.
func (r *Recorder) countRead(ts int64, list []sockdiag.Socket) {
	t := r.tcp
	for i := range list {
		k := &list[i]
		if !k.HasTraffic || k.Inode == 0 {
			continue // orphaned (closed by its process): counted at its close
		}
		c := t.byInode[k.Inode]
		if c == nil || c.row.NetNS != 0 || int(c.row.LPort) != k.LPort || int(c.row.RPort) != k.RPort {
			continue
		}
		t.countTraffic(c, bpftcp.Traffic{BytesAcked: k.Traffic.BytesAcked, BytesReceived: k.Traffic.BytesReceived,
			SegsOut: k.Traffic.SegsOut, SegsIn: k.Traffic.SegsIn}, ts)
	}
}

// trafficRows writes the sums since the last sample as its rows, and starts
// new sums.
func (r *Recorder) trafficRows(ts int64, b *store.Batch) {
	t := r.tcp
	if t == nil || t.traffic == nil {
		return
	}
	s := t.traffic
	for k, v := range s.procs {
		b.ProcNet = append(b.ProcNet, store.ProcNet{TS: ts, PID: k.pid, StartTime: k.start, IfName: k.dev, Family: k.family,
			TxBytes: v[0], RxBytes: v[1], TxSegs: v[2], RxSegs: v[3]})
	}
	for k, v := range s.pairs {
		b.NetPairs = append(b.NetPairs, store.NetPair{TS: ts, LAddr: k.laddr, RAddr: k.raddr, IfName: k.dev, Family: k.family,
			TxBytes: v[0], RxBytes: v[1], TxSegs: v[2], RxSegs: v[3]})
	}
	clear(s.procs)
	clear(s.pairs)
}

// trafficStats: recorder_stats rows for the reads (cumulative counts, as
// the other TCP sources).
func (t *tcpTracker) trafficStats() map[string]int64 {
	if t.traffic == nil || t.traffic.reads == 0 {
		return nil
	}
	return map[string]int64{"tcp_traffic_reads": t.traffic.reads, "tcp_traffic_read_ms": t.traffic.readUS / 1000,
		"tcp_traffic_cut": t.traffic.cuts}
}
