package recorder

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"clifr/internal/bpftcp"
	"clifr/internal/procfs"
	"clifr/internal/sockdiag"
	"clifr/internal/store"
)

func tcpEvent(sk uint64, old, new int, l string, lp int, r string, rp int) bpftcp.Event {
	return bpftcp.Event{Kind: bpftcp.State, SK: sk, Old: old, New: new, Family: 2,
		SAddr: netip.MustParseAddr(l), SPort: lp, DAddr: netip.MustParseAddr(r), DPort: rp}
}

// A connection first seen in a keyframe, then closed by events, must be
// written closed and not reopened at shutdown.
func TestKeyframeThenClose(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	r.tcp = newTCPTracker(nil)
	tr := r.tcp
	tr.pendingDump = []sockdiag.Socket{{Proto: "tcp", Family: 4, State: 1, LAddr: netip.MustParseAddr("127.0.0.1"), LPort: 30000,
		RAddr: netip.MustParseAddr("127.0.0.3"), RPort: 54761, Inode: 99}}
	tr.dumpStart = 1000
	var b store.Batch
	r.applyTCP(&b)
	r.keyframe(&b)
	r.flushTCP(1000, &b)
	if len(b.TCPConns) != 1 || b.TCPConns[0].Source != store.SrcKeyframe {
		t.Fatalf("keyframe adoption: %+v", b.TCPConns)
	}
	id := b.TCPConns[0].ID

	tr.queue = []bpftcp.Event{
		tcpEvent(7, 1, 8, "127.0.0.1", 30000, "127.0.0.3", 54761),
		tcpEvent(7, 8, 9, "127.0.0.1", 30000, "127.0.0.3", 54761),
		tcpEvent(7, 9, 7, "127.0.0.1", 30000, "127.0.0.3", 54761),
	}
	b = store.Batch{}
	r.applyTCP(&b)
	r.flushTCP(2000, &b)
	closed := false
	for _, c := range b.TCPConns {
		if c.ID == id && c.CloseTS != 0 {
			closed = true
		}
	}
	if !closed || len(b.TCPTrans) != 3 {
		t.Errorf("close by events: conns %+v, transitions %d", b.TCPConns, len(b.TCPTrans))
	}
	b = store.Batch{}
	r.closeAllTCP(3000, &b)
	if len(b.TCPConns) != 0 {
		t.Errorf("reopened at shutdown: %+v", b.TCPConns)
	}
}

// Two connections on the same sock pointer, both closed within one sample:
// both must be written closed.
func TestSockPointerReuse(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	r.tcp = newTCPTracker(nil)
	r.tcp.queue = []bpftcp.Event{
		tcpEvent(7, 7, 2, "127.0.0.1", 0, "127.0.0.2", 80),
		tcpEvent(7, 2, 1, "127.0.0.1", 40000, "127.0.0.2", 80),
		tcpEvent(7, 1, 7, "127.0.0.1", 40000, "127.0.0.2", 80),
		tcpEvent(7, 7, 2, "127.0.0.1", 0, "127.0.0.2", 80),
		tcpEvent(7, 2, 1, "127.0.0.1", 40001, "127.0.0.2", 80),
		tcpEvent(7, 1, 7, "127.0.0.1", 40001, "127.0.0.2", 80),
	}
	var b store.Batch
	r.applyTCP(&b)
	r.flushTCP(1000, &b)
	closed := 0
	for _, c := range b.TCPConns {
		if c.CloseTS != 0 {
			closed++
		}
	}
	if len(b.TCPConns) != 2 || closed != 2 {
		t.Errorf("want 2 closed connections, got %+v", b.TCPConns)
	}
}

func TestMountDiff(t *testing.T) {
	w := &mountWatch{known: map[int]procfs.MountInfo{}}
	root := procfs.MountInfo{ID: 1, Point: "/", Source: "/dev/sda", FSType: "ext4", Options: "rw"}
	nfs := procfs.MountInfo{ID: 9, Point: "/srv", Source: "srv:/x", FSType: "nfs4", Options: "rw"}
	w.diff([]procfs.MountInfo{root}, 1000, "present")
	w.diff([]procfs.MountInfo{root, nfs}, 2000, "mount")
	nfs.Options = "ro"
	w.diff([]procfs.MountInfo{root, nfs}, 3000, "mount")
	w.diff([]procfs.MountInfo{root}, 4000, "mount")
	if f := w.fresh(); len(f) != 4 || len(w.fresh()) != 0 {
		t.Errorf("fresh: %v", f)
	}
	var got []string
	all, fresh := w.take()
	if len(fresh) != 0 {
		t.Errorf("take gave %v again", fresh)
	}
	for _, e := range all {
		got = append(got, fmt.Sprintf("%d %s %s", e.TS, e.Action, e.Point))
	}
	want := "[1000 present / 2000 mount /srv 3000 remount /srv 4000 unmount /srv]"
	if fmt.Sprint(got) != want {
		t.Errorf("got %v", got)
	}
}

// The whole table again as "present" rows in the next UTC hour.
func TestMountRefresh(t *testing.T) {
	hour := time.Hour.Milliseconds()
	w := &mountWatch{known: map[int]procfs.MountInfo{}, snapAt: 1_790_000_000_000/hour*hour + 10_000}
	root := procfs.MountInfo{ID: 1, Point: "/", Source: "/dev/sda", FSType: "ext4", Options: "rw"}
	nfs := procfs.MountInfo{ID: 9, Point: "/srv", Source: "srv:/x", FSType: "nfs4", Options: "rw"}
	w.diff([]procfs.MountInfo{root, nfs}, w.snapAt, "present")
	w.take()
	w.refresh(w.snapAt + hour - 20_000) // 59:50 into the same hour
	if p, _ := w.take(); len(p) != 0 {
		t.Fatalf("snapshot within the hour: %+v", p)
	}
	w.refresh(w.snapAt + hour - 5_000) // 0:05 into the next
	var got []string
	left, _ := w.take()
	for _, e := range left {
		got = append(got, fmt.Sprintf("%s %s %d", e.Action, e.Point, e.Seq))
	}
	if fmt.Sprint(got) != "[present / 0 present /srv 1]" {
		t.Errorf("got %v", got)
	}
}

// The exact end of a time-wait socket replaces the 60 s estimate.
func TestTimeWaitEnd(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	r.tcp = newTCPTracker(nil)
	end := tcpEvent(0x99, 0, 0, "127.0.0.1", 40000, "127.0.0.2", 80)
	end.Kind = bpftcp.TimeWaitEnd
	r.tcp.queue = []bpftcp.Event{
		tcpEvent(7, 7, 2, "127.0.0.1", 0, "127.0.0.2", 80),
		tcpEvent(7, 2, 1, "127.0.0.1", 40000, "127.0.0.2", 80),
		{Kind: bpftcp.TimeWaitStart, SK: 7, New: bpftcp.TimeWait},
		tcpEvent(7, 5, 7, "127.0.0.1", 40000, "127.0.0.2", 80),
	}
	var b store.Batch
	r.applyTCP(&b)
	r.flushTCP(1000, &b)
	r.tcp.queue = []bpftcp.Event{end}
	b = store.Batch{}
	r.applyTCP(&b)
	r.flushTCP(2000, &b)
	if len(b.TCPConns) != 1 || b.TCPConns[0].LingerUntil == 0 || b.TCPConns[0].LingerUntil-b.TCPConns[0].CloseTS >= 60_000 {
		t.Fatalf("exact end not applied: %+v", b.TCPConns)
	}
}

// A connection whose TCP_CLOSE was not reported, then a new socket at the
// same address (an accepted connection): two connections, the first closed,
// each with its own addresses.
func TestMissedClose(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	r.tcp = newTCPTracker(nil)
	r.tcp.queue = []bpftcp.Event{
		tcpEvent(7, 7, 2, "127.0.0.1", 0, "127.0.0.2", 80),
		tcpEvent(7, 2, 1, "127.0.0.1", 40000, "127.0.0.2", 80),
		tcpEvent(7, 1, 4, "127.0.0.1", 40000, "127.0.0.2", 80),
		tcpEvent(7, 10, 3, "127.0.0.2", 80, "127.0.0.1", 40001),
		tcpEvent(7, 3, 1, "127.0.0.2", 80, "127.0.0.1", 40001),
	}
	var b store.Batch
	r.applyTCP(&b)
	r.flushTCP(1000, &b)
	if len(b.TCPConns) != 2 || len(b.Guard) != 1 || b.Guard[0].Kind != "tcp_close_missed" {
		t.Fatalf("want 2 connections and a tcp_close_missed event, got %+v, %+v", b.TCPConns, b.Guard)
	}
	for _, c := range b.TCPConns {
		switch c.LPort {
		case 40000:
			if c.CloseTS == 0 || c.Direction != store.DirActive || c.FinalState != 4 {
				t.Errorf("first connection not closed: %+v", c)
			}
		case 80:
			if c.CloseTS != 0 || c.Direction != store.DirPassive || c.RPort != 40001 {
				t.Errorf("second connection: %+v", c)
			}
		default:
			t.Errorf("unexpected connection %+v", c)
		}
	}
}

// A connection open in events but gone from a keyframe (its close was
// missed) must be written closed.
func TestReconciledClose(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	r.tcp = newTCPTracker(nil)
	r.tcp.queue = []bpftcp.Event{
		tcpEvent(7, 7, 2, "127.0.0.1", 0, "127.0.0.2", 80),
		tcpEvent(7, 2, 1, "127.0.0.1", 40000, "127.0.0.2", 80),
	}
	var b store.Batch
	r.applyTCP(&b)
	r.flushTCP(1000, &b)
	if len(b.TCPConns) != 1 || b.TCPConns[0].CloseTS != 0 {
		t.Fatalf("want 1 open connection, got %+v", b.TCPConns)
	}
	start := b.TCPConns[0].OpenTS + 60_000
	r.tcp.keyframes = 1 // not the initial keyframe
	r.tcp.pendingDump, r.tcp.dumpStart = []sockdiag.Socket{}, start
	b = store.Batch{}
	r.applyTCP(&b)
	r.keyframe(&b)
	r.flushTCP(start, &b)
	if len(b.Guard) != 1 || b.Guard[0].Kind != "tcp_reconciled" {
		t.Fatalf("want a tcp_reconciled event, got %+v", b.Guard)
	}
	if len(b.TCPConns) != 1 || b.TCPConns[0].CloseTS != start {
		t.Errorf("reconciled connection not written closed: %+v", b.TCPConns)
	}
}

// A reset counted after a connection's TCP_CLOSE belongs to it, not to the
// next connection at the same sock pointer.
func TestLateCount(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	r.tcp = newTCPTracker(nil)
	r.tcp.queue = []bpftcp.Event{
		tcpEvent(7, 10, 3, "127.0.0.2", 80, "127.0.0.1", 40000),
		tcpEvent(7, 3, 1, "127.0.0.2", 80, "127.0.0.1", 40000),
		tcpEvent(7, 1, 7, "127.0.0.2", 80, "127.0.0.1", 40000),
		{Kind: bpftcp.ActiveReset, SK: 7},
		{Kind: bpftcp.LateCount, SK: 7, ResetsSent: 1},
		tcpEvent(7, 10, 3, "127.0.0.2", 80, "127.0.0.1", 40001), // the pointer reused
		tcpEvent(7, 3, 1, "127.0.0.2", 80, "127.0.0.1", 40001),
	}
	var b store.Batch
	r.applyTCP(&b)
	r.flushTCP(1000, &b)
	for _, c := range b.TCPConns {
		switch {
		case c.RPort == 40000 && c.ResetsSent != 2:
			t.Errorf("aborted connection: %d resets sent, want 2", c.ResetsSent)
		case c.RPort == 40001 && c.ResetsSent != 0:
			t.Errorf("next connection at the pointer: %d resets sent, want 0", c.ResetsSent)
		}
	}
	if len(b.TCPConns) != 2 {
		t.Errorf("want 2 connections, got %d", len(b.TCPConns))
	}
}

// A listener first seen in a keyframe, then closed: the close event (from
// a sock pointer the tracker has not seen) must close it.
func TestKeyframeListenerClose(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	r.tcp = newTCPTracker(nil)
	tr := r.tcp
	tr.pendingDump = []sockdiag.Socket{{Proto: "tcp", Family: 4, State: bpftcp.Listen, LAddr: netip.MustParseAddr("0.0.0.0"), LPort: 1739,
		RAddr: netip.MustParseAddr("0.0.0.0"), Inode: 99}}
	tr.dumpStart = 1000
	var b store.Batch
	r.applyTCP(&b)
	r.keyframe(&b)
	r.flushTCP(1000, &b)
	tr.queue = []bpftcp.Event{tcpEvent(9, bpftcp.Listen, bpftcp.Close, "0.0.0.0", 1739, "0.0.0.0", 0)}
	b = store.Batch{}
	r.applyTCP(&b)
	r.flushTCP(2000, &b)
	closed := 0
	for _, c := range b.TCPConns {
		if c.Source == store.SrcKeyframe && c.CloseTS != 0 {
			closed++
		}
	}
	if closed != 1 || len(b.TCPConns) != 1 {
		t.Errorf("the listener from the keyframe was not closed by its close event: %+v", b.TCPConns)
	}
}

// A connection in a later keyframe whose connect event is applied only in
// the next sample (it came just before the dump): one connection, not
// counted as missed by the events.
func TestDeferredDumpRow(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	r.tcp = newTCPTracker(nil)
	tr := r.tcp
	tr.keyframes = 1 // not the initial keyframe
	tr.pendingDump = []sockdiag.Socket{{Proto: "tcp", Family: 4, State: bpftcp.SynSent, LAddr: netip.MustParseAddr("127.0.0.1"),
		LPort: 40000, RAddr: netip.MustParseAddr("127.0.0.2"), RPort: 443, Inode: 77}}
	tr.dumpStart = 1000
	var b store.Batch
	r.applyTCP(&b)
	r.resolveDeferred(&b)
	r.keyframe(&b)
	r.flushTCP(1000, &b)
	if len(b.Reconcile) != 0 || len(tr.deferred) != 1 {
		t.Fatalf("the row should wait: %d reconcile rows, %d deferred", len(b.Reconcile), len(tr.deferred))
	}
	tr.queue = []bpftcp.Event{tcpEvent(5, bpftcp.Close, bpftcp.SynSent, "127.0.0.1", 40000, "127.0.0.2", 443)}
	b = store.Batch{}
	r.applyTCP(&b)
	r.resolveDeferred(&b)
	r.flushTCP(2000, &b)
	if len(b.Reconcile) != 1 || b.Reconcile[0].MissingFromEvents != 0 {
		t.Errorf("reconcile: %+v", b.Reconcile)
	}
	if len(b.TCPConns) != 1 || b.TCPConns[0].Source != store.SrcEBPF {
		t.Errorf("want one connection from the event, got %+v", b.TCPConns)
	}
	if len(b.Keyframes) != 1 || b.Keyframes[0].ConnID != b.TCPConns[0].ID {
		t.Errorf("keyframe row not linked to the connection: %+v", b.Keyframes)
	}
	// Still unknown after the next sample: adopted from the dump, counted.
	tr.keyframes = 2
	tr.pendingDump = []sockdiag.Socket{{Proto: "tcp", Family: 4, State: 1, LAddr: netip.MustParseAddr("127.0.0.1"),
		LPort: 40001, RAddr: netip.MustParseAddr("127.0.0.2"), RPort: 443, Inode: 78}}
	tr.dumpStart = 3000
	b = store.Batch{}
	r.applyTCP(&b)
	r.resolveDeferred(&b)
	r.keyframe(&b)
	r.applyTCP(&b)
	r.resolveDeferred(&b)
	if len(b.Reconcile) != 1 || b.Reconcile[0].MissingFromEvents != 1 {
		t.Errorf("unexplained row: reconcile %+v", b.Reconcile)
	}
}

// A keyframe row deferred at the last sample, whose connection's events
// (open and close) are applied only at shutdown: one connection, from the
// events. Shutdown once wrote the closed connection (clearing what closed
// in the sample) before deciding the deferred rows, so the row was adopted
// from the dump as a second connection.
func TestDeferredDumpRowAtShutdown(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	r.tcp = newTCPTracker(nil)
	tr := r.tcp
	tr.keyframes = 1 // not the initial keyframe
	tr.pendingDump = []sockdiag.Socket{{Proto: "tcp", Family: 4, State: bpftcp.SynSent, LAddr: netip.MustParseAddr("127.0.0.1"),
		LPort: 40000, RAddr: netip.MustParseAddr("127.0.0.2"), RPort: 443, Inode: 77}}
	tr.dumpStart = 1000
	var b store.Batch
	r.applyTCP(&b)
	r.resolveDeferred(&b)
	r.keyframe(&b)
	r.flushTCP(1000, &b)
	if len(tr.deferred) != 1 {
		t.Fatalf("the row should wait: %d deferred", len(tr.deferred))
	}
	r.lastTS = 1000
	tr.queue = []bpftcp.Event{
		tcpEvent(5, bpftcp.Close, bpftcp.SynSent, "127.0.0.1", 40000, "127.0.0.2", 443),
		tcpEvent(5, bpftcp.SynSent, bpftcp.Close, "127.0.0.1", 40000, "127.0.0.2", 443),
	}
	if err := r.shutdown(); err != nil {
		t.Fatal(err)
	}
	p := r.pending
	if len(p.TCPConns) != 1 || p.TCPConns[0].Source != store.SrcEBPF {
		t.Errorf("want one connection from the events, got %+v", p.TCPConns)
	}
	if len(p.Reconcile) != 1 || p.Reconcile[0].MissingFromEvents != 0 {
		t.Errorf("reconcile: %+v", p.Reconcile)
	}
}

// A connect stuck in SYN_SENT: its state event has no local port (the
// kernel picks it after), the connect's return reports it, and a later
// keyframe matches the connection instead of adopting a second one.
func TestLocalPort(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	r.tcp = newTCPTracker(nil)
	tr := r.tcp
	tr.keyframes = 1
	tr.queue = []bpftcp.Event{tcpEvent(5, bpftcp.Close, bpftcp.SynSent, "10.0.0.1", 0, "10.0.0.9", 443),
		{Kind: bpftcp.LocalPort, SK: 5, Family: 2, SAddr: netip.MustParseAddr("10.0.0.1"), SPort: 50900,
			DAddr: netip.MustParseAddr("10.0.0.9"), DPort: 443}}
	var b store.Batch
	r.applyTCP(&b)
	r.flushTCP(1000, &b)
	tr.pendingDump = []sockdiag.Socket{{Proto: "tcp", Family: 4, State: bpftcp.SynSent, LAddr: netip.MustParseAddr("10.0.0.1"),
		LPort: 50900, RAddr: netip.MustParseAddr("10.0.0.9"), RPort: 443, Inode: 77}}
	tr.dumpStart = 2000
	b = store.Batch{}
	r.applyTCP(&b)
	r.resolveDeferred(&b)
	r.keyframe(&b)
	r.applyTCP(&b)
	r.resolveDeferred(&b)
	r.flushTCP(3000, &b)
	if len(b.Reconcile) != 1 || b.Reconcile[0].MissingFromEvents != 0 {
		t.Errorf("reconcile: %+v", b.Reconcile)
	}
	for _, c := range b.TCPConns {
		if c.Source != store.SrcEBPF || c.LPort != 50900 {
			t.Errorf("connection %+v", c)
		}
	}
}

// A close from FIN_WAIT2 or CLOSING without a time-wait start (the kernel
// skipped that program) still leaves a time-wait socket; with a reset it
// does not, and a reported start is kept as it is.
func TestTimeWaitInferred(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	r.tcp = newTCPTracker(nil)
	conn := func(sk uint64, port int, last int) []bpftcp.Event {
		return []bpftcp.Event{
			tcpEvent(sk, 7, 2, "127.0.0.1", 0, "127.0.0.2", 80),
			tcpEvent(sk, 2, 1, "127.0.0.1", port, "127.0.0.2", 80),
			tcpEvent(sk, 1, 4, "127.0.0.1", port, "127.0.0.2", 80),
			tcpEvent(sk, 4, last, "127.0.0.1", port, "127.0.0.2", 80),
		}
	}
	closeEv := func(sk uint64, port, old int) bpftcp.Event {
		return tcpEvent(sk, old, 7, "127.0.0.1", port, "127.0.0.2", 80)
	}
	reset := closeEv(3, 40002, bpftcp.FinWait2)
	reset.ResetsReceived = 1
	var q []bpftcp.Event
	q = append(append(q, conn(1, 40000, bpftcp.FinWait2)...), closeEv(1, 40000, bpftcp.FinWait2))
	q = append(append(q, conn(2, 40001, bpftcp.Closing)...), closeEv(2, 40001, bpftcp.Closing))
	q = append(append(q, conn(3, 40002, bpftcp.FinWait2)...), reset)
	q = append(append(q, conn(4, 40003, bpftcp.FinWait2)...),
		bpftcp.Event{Kind: bpftcp.TimeWaitStart, SK: 4, New: bpftcp.FinWait2}, closeEv(4, 40003, bpftcp.FinWait2))
	r.tcp.queue = q
	var b store.Batch
	r.applyTCP(&b)
	r.flushTCP(1000, &b)
	if len(b.TCPConns) != 4 {
		t.Fatalf("want 4 connections, got %+v", b.TCPConns)
	}
	for _, c := range b.TCPConns {
		want := map[uint16]uint8{40000: bpftcp.TimeWait, 40001: bpftcp.TimeWait, 40002: 0, 40003: bpftcp.FinWait2}[c.LPort]
		if c.CloseTS == 0 || c.LingerState != want || (want == 0) != (c.LingerUntil == 0) {
			t.Errorf("port %d: linger state %d until %d, want state %d", c.LPort, c.LingerState, c.LingerUntil, want)
		}
		if want == bpftcp.TimeWait && c.LingerUntil-c.CloseTS != timeWaitMS {
			t.Errorf("port %d: time-wait until %d, closed %d", c.LPort, c.LingerUntil, c.CloseTS)
		}
	}
	if r.tcp.twInferred != 2 {
		t.Errorf("%d time-wait starts inferred, want 2", r.tcp.twInferred)
	}
}

// Connections in another network namespace (a container) with the same
// addresses as the host's are separate connections; a keyframe reads that
// namespace through one of its processes (/proc/<pid>/net/tcp) and does not
// close them as missed; a namespace it could not read is not judged.
func TestOtherNetNS(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	r.tcp = newTCPTracker(nil)
	const host, container = 111, 222
	r.hostNetNS = host
	// The container's process: its namespace link and its namespace's sockets
	// (127.0.0.1:40000 -> 127.0.0.1:80, ESTABLISHED, inode 4242).
	fp.set(50, "app", 100, 0)
	os.MkdirAll(filepath.Join(fp.root, "50", "ns"), 0o755)
	os.Symlink(fmt.Sprintf("net:[%d]", container), filepath.Join(fp.root, "50", "ns", "net"))
	os.MkdirAll(filepath.Join(fp.root, "50", "net"), 0o755)
	os.WriteFile(filepath.Join(fp.root, "50", "net", "tcp"), []byte(
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
			"   0: 0100007F:9C40 0100007F:0050 01 00000000:00000000 00:00000000 00000000     0        0 4242 1\n"+
			// Older than the run: no event knows it (adopted at the first read).
			"   1: 0100007F:9C41 0100007F:0050 01 00000000:00000000 00:00000000 00000000     0        0 4343 1\n"), 0o644)
	r.procs[procKey{pid: 50, start: 1}] = &procEntry{key: procKey{pid: 50, start: 1}, upd: store.ProcUpdate{NetNS: container}}

	ev := func(sk uint64, old, new int, ns uint32) bpftcp.Event {
		e := tcpEvent(sk, old, new, "127.0.0.1", 40000, "127.0.0.1", 80)
		e.NetNS = ns
		return e
	}
	r.tcp.queue = []bpftcp.Event{ev(7, 7, 2, host), ev(7, 2, 1, host), ev(8, 7, 2, container), ev(8, 2, 1, container)}
	var b store.Batch
	r.applyTCP(&b)
	r.flushTCP(1000, &b)
	if len(b.TCPConns) != 2 {
		t.Fatalf("same addresses in two namespaces: %d connections, want 2: %+v", len(b.TCPConns), b.TCPConns)
	}
	ns := map[uint32]bool{}
	for _, c := range b.TCPConns {
		ns[c.NetNS] = true
	}
	if !ns[0] || !ns[container] {
		t.Errorf("namespaces written: %v, want 0 (host) and %d", ns, container)
	}

	// A later keyframe: the host's dump has the host's connection, the
	// container's comes from its process's /proc/50/net/tcp.
	r.tcp.keyframes = 1
	host1 := []sockdiag.Socket{{Proto: "tcp", Family: 4, State: 1, LAddr: netip.MustParseAddr("127.0.0.1"), LPort: 40000,
		RAddr: netip.MustParseAddr("127.0.0.1"), RPort: 80, Inode: 4141}}
	r.tcp.pendingDump, r.tcp.pendingNS = r.otherNetNSSockets(host1)
	r.tcp.dumpStart = 100_000
	b = store.Batch{}
	r.applyTCP(&b)
	r.keyframe(&b)
	r.flushTCP(100_000, &b)
	for _, g := range b.Guard {
		t.Errorf("guard event: %+v (a connection closed as missed)", g)
	}
	var kfNS []uint32
	for _, k := range b.Keyframes {
		kfNS = append(kfNS, k.NetNS)
	}
	if len(b.Keyframes) != 3 || kfNS[0] != 0 || kfNS[1] != container || kfNS[2] != container {
		t.Errorf("keyframe rows' namespaces: %v, want the host's and two of the container's", kfNS)
	}
	// The namespace's first read is its initial keyframe: the older
	// connection is adopted now, not counted as missed by the events.
	adopted := false
	for _, c := range b.TCPConns {
		adopted = adopted || c.LPort == 40001 && c.NetNS == container && c.Source == store.SrcKeyframe
	}
	if !adopted || len(r.tcp.deferred) != 0 {
		t.Errorf("older connection of the namespace not adopted at its first read (deferred %d): %+v", len(r.tcp.deferred), b.TCPConns)
	}
	for _, rc := range b.Reconcile {
		if rc.MissingFromEvents != 0 {
			t.Errorf("counted as missed by events: %+v", rc)
		}
	}

	// The container's process is gone: its namespace is not read, and its
	// connection is not closed for being missing from the dump.
	os.Remove(filepath.Join(fp.root, "50", "ns", "net"))
	r.tcp.pendingDump, r.tcp.pendingNS = r.otherNetNSSockets(host1)
	r.tcp.dumpStart = 200_000
	b = store.Batch{}
	r.applyTCP(&b)
	r.keyframe(&b)
	r.flushTCP(200_000, &b)
	for _, g := range b.Guard {
		t.Errorf("unread namespace judged: %+v", g)
	}
}

// TestKeyframeAfterLoss: lost TCP events bring the next keyframe forward
// to the first sample a minute after the previous one; without losses the
// keyframe interval holds.
func TestKeyframeAfterLoss(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	r.cfg.KeyframeInterval = 5 * time.Minute
	r.tcp = newTCPTracker(nil)
	r.listSockets = func() ([]sockdiag.Socket, error) { return nil, nil }
	tr := r.tcp
	if !r.prepareKeyframe(1000) {
		t.Fatal("no first keyframe")
	}
	tr.keyframes++
	ago := func(d time.Duration) { tr.lastKeyframe = time.Now().Add(-d) }
	ago(2 * time.Minute)
	if r.prepareKeyframe(2000) {
		t.Error("keyframe after 2 minutes without losses")
	}
	tr.mu.Lock()
	tr.overflow += 10 // events refused by a full queue
	tr.mu.Unlock()
	ago(30 * time.Second)
	if r.prepareKeyframe(3000) {
		t.Error("keyframe 30 s after the last one")
	}
	ago(61 * time.Second)
	if !r.prepareKeyframe(4000) {
		t.Error("no keyframe a minute after losses")
	}
	ago(2 * time.Minute)
	if r.prepareKeyframe(5000) {
		t.Error("keyframe again without new losses")
	}
	ago(5 * time.Minute)
	if !r.prepareKeyframe(6000) {
		t.Error("no keyframe after the interval")
	}
}

// TestBoundDevice: a host socket bound to a device (SO_BINDTODEVICE, a VRF)
// takes the device's name from its events, as ss prints "addr%if", without a
// keyframe (2026-12-01: NetworkManager's connectivity check lost its
// %wlp0s20f3 between keyframes); another namespace's index is not named.
func TestBoundDevice(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	r.tcp = newTCPTracker(nil)
	const host, container = 111, 222
	r.hostNetNS = host
	ev := func(sk uint64, old, new int, lp int, ns uint32, ifIndex int) bpftcp.Event {
		e := tcpEvent(sk, old, new, "127.0.0.1", lp, "127.0.0.1", 47123)
		e.NetNS, e.IfIndex = ns, ifIndex
		return e
	}
	lo := 1 // the loopback device's index in every namespace
	r.tcp.queue = []bpftcp.Event{
		ev(7, 7, 2, 56854, host, lo), ev(7, 2, 1, 56854, host, lo), // bound to lo
		ev(8, 7, 2, 56855, host, 0), ev(8, 2, 1, 56855, host, 0), // not bound
		ev(9, 7, 2, 56856, container, lo), ev(9, 2, 1, 56856, container, lo),
	}
	var b store.Batch
	r.applyTCP(&b)
	r.flushTCP(1000, &b)
	got := map[uint16]string{}
	for _, c := range b.TCPConns {
		got[c.LPort] = c.IfName.String()
	}
	want := map[uint16]string{56854: "lo", 56855: "", 56856: ""}
	for p, w := range want {
		if got[p] != w {
			t.Errorf("port %d: ifname %q, want %q (all: %v)", p, got[p], w, got)
		}
	}
}

// A FIN_WAIT2 time-wait socket becomes TIME_WAIT when the peer's FIN comes
// (its timer restarts): one FIN_WAIT2 -> TIME_WAIT transition after the
// close, linger_state kept, the end 60 s after the FIN; a FIN again only
// moves the end. Without the event, a keyframe that sees TIME_WAIT does it.
func TestTimeWaitRearm(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	r.tcp = newTCPTracker(nil)
	conn := func(sk uint64, port int) []bpftcp.Event {
		return []bpftcp.Event{
			tcpEvent(sk, 7, 2, "127.0.0.1", 0, "127.0.0.2", 80),
			tcpEvent(sk, 2, 1, "127.0.0.1", port, "127.0.0.2", 80),
			tcpEvent(sk, 1, 4, "127.0.0.1", port, "127.0.0.2", 80),
			tcpEvent(sk, 4, 5, "127.0.0.1", port, "127.0.0.2", 80),
			{Kind: bpftcp.TimeWaitStart, SK: sk, New: bpftcp.FinWait2},
			tcpEvent(sk, 5, 7, "127.0.0.1", port, "127.0.0.2", 80),
		}
	}
	rearm := tcpEvent(0x99, 0, bpftcp.TimeWait, "127.0.0.1", 40000, "127.0.0.2", 80)
	rearm.Kind = bpftcp.TimeWaitRearm
	r.tcp.queue = append(conn(1, 40000), conn(2, 40001)...)
	var b store.Batch
	r.applyTCP(&b)
	r.flushTCP(1000, &b)
	for _, ev := range []bpftcp.Event{rearm, rearm} {
		r.tcp.queue = []bpftcp.Event{ev}
		b = store.Batch{}
		r.applyTCP(&b)
		r.flushTCP(2000, &b)
	}
	trans := func(b store.Batch) (n int, ts int64) {
		for _, x := range b.TCPTrans {
			if x.Old == bpftcp.FinWait2 && x.New == bpftcp.TimeWait {
				n, ts = n+1, x.TS
			}
		}
		return
	}
	if n, _ := trans(b); n != 0 {
		t.Errorf("a second FIN: %d transitions, want none", n)
	}
	// The first FIN, again, to see its rows.
	r2, _ := newTestRecorder(t, fp.root)
	r2.tcp = newTCPTracker(nil)
	r2.tcp.queue = append(conn(1, 40000), rearm)
	b = store.Batch{}
	r2.applyTCP(&b)
	r2.flushTCP(1000, &b)
	n, ts := trans(b)
	if n != 1 || len(b.TCPConns) != 1 {
		t.Fatalf("%d transitions, rows %+v", n, b.TCPConns)
	}
	if c := b.TCPConns[0]; c.LingerState != bpftcp.FinWait2 || c.LingerUntil != ts+timeWaitMS || ts < c.CloseTS {
		t.Errorf("linger state %d until %d, FIN at %d, closed %d", c.LingerState, c.LingerUntil, ts, c.CloseTS)
	}

	// Port 40001 had no event: the keyframe sees it as TIME_WAIT.
	c := r.tcp.lingering[tuple{store.AddrOf(netip.MustParseAddr("127.0.0.1")), store.AddrOf(netip.MustParseAddr("127.0.0.2")), 40001, 80, 4, 0}]
	if c == nil {
		t.Fatal("port 40001 not lingering")
	}
	b = store.Batch{}
	s := sockdiag.Socket{State: bpftcp.TimeWait, Expires: 50_000}
	r.tcp.dumpRow(r, &b, s, store.KeyframeRow{State: bpftcp.TimeWait}, c.tuple(), c, 5000)
	if n, ts := trans(b); n != 1 || ts != 5000 || c.row.LingerState != bpftcp.FinWait2 || c.row.LingerUntil != 55_000 {
		t.Errorf("keyframe: %d transitions at %d, linger state %d until %d", n, ts, c.row.LingerState, c.row.LingerUntil)
	}
}

// TestTimeWaitUninferred: a close from FIN_WAIT2 without a time-wait start
// infers TIME_WAIT, but a reset counted after the close (the kernel aborted
// the connection: data after the application's close) undoes it; a late
// retransmit alone does not.
func TestTimeWaitUninferred(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	r.tcp = newTCPTracker(nil)
	conn := func(sk uint64, port int) []bpftcp.Event {
		return []bpftcp.Event{
			tcpEvent(sk, 7, 2, "127.0.0.1", 0, "127.0.0.2", 443),
			tcpEvent(sk, 2, 1, "127.0.0.1", port, "127.0.0.2", 443),
			tcpEvent(sk, 1, 4, "127.0.0.1", port, "127.0.0.2", 443),
			tcpEvent(sk, 4, 5, "127.0.0.1", port, "127.0.0.2", 443),
			tcpEvent(sk, 5, 7, "127.0.0.1", port, "127.0.0.2", 443),
		}
	}
	late := func(sk uint64, resets, retr uint32) bpftcp.Event {
		return bpftcp.Event{Kind: bpftcp.LateCount, SK: sk, ResetsSent: resets, Retransmits: retr}
	}
	q := append(conn(1, 40000), late(1, 1, 0))
	q = append(append(q, conn(2, 40001)...), late(2, 0, 1))
	r.tcp.queue = q
	var b store.Batch
	r.applyTCP(&b)
	r.flushTCP(1000, &b)
	got := map[uint16]store.TCPConn{}
	for _, c := range b.TCPConns {
		got[c.LPort] = c
	}
	if c := got[40000]; c.LingerState != 0 || c.LingerUntil != 0 || c.ResetsSent != 1 {
		t.Errorf("aborted: linger state %d until %d, resets sent %d; want no time-wait", c.LingerState, c.LingerUntil, c.ResetsSent)
	}
	if c := got[40001]; c.LingerState != bpftcp.TimeWait || c.LingerUntil == 0 {
		t.Errorf("late retransmit: linger state %d until %d; want TIME_WAIT", c.LingerState, c.LingerUntil)
	}
	if r.tcp.twInferred != 2 || r.tcp.twUninferred != 1 {
		t.Errorf("inferred %d, undone %d; want 2, 1", r.tcp.twInferred, r.tcp.twUninferred)
	}
	if len(r.tcp.lingering) != 1 {
		t.Errorf("%d lingering after the flush, want 1", len(r.tcp.lingering))
	}
}

// Retransmits (schema 18): a tcp_retrans row each, with the connection the
// recorder tracks at that pointer (0 for one it does not), the running
// process (not the owner: its files are not marked for a walk) and the
// sequence number; the connection's own counter still comes at its close.
func TestRetransRows(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	r.tcp = newTCPTracker(nil)
	re := func(sk uint64, pid int, state int, tlp bool, seq uint32) bpftcp.Event {
		e := tcpEvent(sk, 0, state, "127.0.0.1", 40000, "127.0.0.2", 80)
		e.Kind, e.Owner.PID, e.TLP, e.Seq = bpftcp.Retrans, pid, tlp, seq
		return e
	}
	r.tcp.queue = []bpftcp.Event{
		tcpEvent(7, 7, 2, "127.0.0.1", 0, "127.0.0.2", 80),
		tcpEvent(7, 2, 1, "127.0.0.1", 40000, "127.0.0.2", 80),
		re(7, 4242, bpftcp.Established, false, 12345),
		re(7, 0, bpftcp.Established, true, 0),
		re(9, 0, bpftcp.FinWait1, false, 99),
	}
	var b store.Batch
	r.applyTCP(&b)
	if len(b.TCPRetrans) != 3 {
		t.Fatalf("%d retransmit rows: %+v", len(b.TCPRetrans), b.TCPRetrans)
	}
	id := r.tcp.conns[7].row.ID
	g := b.TCPRetrans
	if g[0].ConnID != id || g[0].PID != 4242 || g[0].Seq != 12345 || g[0].State != bpftcp.Established || g[0].TLP ||
		g[0].LPort != 40000 || g[0].RPort != 80 || g[0].Family != 4 || g[1].ConnID != id || !g[1].TLP || g[2].ConnID != 0 || g[2].State != bpftcp.FinWait1 {
		t.Errorf("%+v", g)
	}
	if r.tcp.fdActive[4242] {
		t.Error("the running process of a retransmit was marked for an fd walk")
	}
}

// A retransmit of a socket a keyframe adopted (addresses only) finds it by
// its addresses and attaches its pointer, as its first state change would.
func TestRetransAdopted(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	r.tcp = newTCPTracker(nil)
	var b store.Batch
	c := r.tcp.newConn(r, 1000, store.SrcKeyframe)
	e := tcpEvent(5, 0, bpftcp.Established, "10.0.0.1", 5000, "10.0.0.2", 443)
	tp := eventTuple(&e)
	c.row.Family, c.row.LAddr, c.row.LPort, c.row.RAddr, c.row.RPort = tp.family, tp.laddr, tp.lport, tp.raddr, tp.rport
	r.tcp.unattached[tp] = c
	e.Kind = bpftcp.Retrans
	r.tcp.queue = []bpftcp.Event{e}
	r.applyTCP(&b)
	if len(b.TCPRetrans) != 1 || b.TCPRetrans[0].ConnID != c.row.ID || r.tcp.conns[5] != c || r.tcp.unattached[tp] != nil {
		t.Errorf("%+v", b.TCPRetrans)
	}
}

// TestFinalKeyframe: TCP events lost since the last keyframe make shutdown
// dump once more; a connection gone from that dump is written closed at the
// last sample, not open until the stop (2026-12-07: 60,450 connections of a
// flood). Without losses shutdown does not dump.
func TestFinalKeyframe(t *testing.T) {
	for _, lost := range []bool{false, true} {
		fp := newFakeProc(t)
		r, _ := newTestRecorder(t, fp.root)
		r.tcp = newTCPTracker(nil)
		tr := r.tcp
		tr.keyframes = 1
		dumps := 0
		r.listSockets = func() ([]sockdiag.Socket, error) {
			dumps++
			return []sockdiag.Socket{{Proto: "tcp", Family: 4, State: bpftcp.Established, LAddr: netip.MustParseAddr("127.0.0.2"),
				LPort: 40001, RAddr: netip.MustParseAddr("127.0.0.1"), RPort: 30000}}, nil
		}
		tr.queue = []bpftcp.Event{
			tcpEvent(5, bpftcp.Close, bpftcp.SynSent, "127.0.0.2", 40000, "127.0.0.1", 30000),
			tcpEvent(5, bpftcp.SynSent, bpftcp.Established, "127.0.0.2", 40000, "127.0.0.1", 30000),
			tcpEvent(6, bpftcp.Close, bpftcp.SynSent, "127.0.0.2", 40001, "127.0.0.1", 30000),
			tcpEvent(6, bpftcp.SynSent, bpftcp.Established, "127.0.0.2", 40001, "127.0.0.1", 30000),
		}
		var b store.Batch
		r.applyTCP(&b)
		r.flushTCP(1000, &b)
		if lost { // the close of 40000 was among them
			tr.mu.Lock()
			tr.overflow += 10
			tr.mu.Unlock()
		}
		r.lastTS = time.Now().UnixMilli()
		if err := r.shutdown(); err != nil {
			t.Fatal(err)
		}
		if want := map[bool]int{false: 0, true: 1}[lost]; dumps != want {
			t.Errorf("lost=%v: %d dumps, want %d", lost, dumps, want)
		}
		closeTS := map[uint16]int64{}
		for _, c := range r.pending.TCPConns {
			closeTS[c.LPort] = c.CloseTS
		}
		if want := map[bool]int64{false: 0, true: r.lastTS}[lost]; closeTS[40000] != want {
			t.Errorf("lost=%v: the connection gone from the dump closed at %d, want %d", lost, closeTS[40000], want)
		}
		if ts, ok := closeTS[40001]; !ok || ts != 0 {
			t.Errorf("lost=%v: the connection in the dump: written %v, closed at %d", lost, ok, ts)
		}
		if lost && (len(r.pending.Reconcile) != 1 || r.pending.Reconcile[0].ExtraInEvents != 1) {
			t.Errorf("reconcile: %+v", r.pending.Reconcile)
		}
	}
}

// TCP traffic (proc_net, net_pairs): a connection born in the run counts
// from zero, a read in between splits its bytes between two intervals, its
// close brings the rest; one adopted from a keyframe counts from its first
// read; rows only where something moved.
func TestTraffic(t *testing.T) {
	fp := newFakeProc(t)
	r, _ := newTestRecorder(t, fp.root)
	r.tcp = newTCPTracker(nil)
	r.tcp.traffic = newTrafficSums()
	tr := r.tcp
	owner := bpftcp.Owner{PID: 100, StartNS: 5_000_000_000, FD: 3}
	connect := tcpEvent(7, bpftcp.Close, bpftcp.SynSent, "127.0.0.1", 40000, "127.0.0.2", 80)
	connect.Owner = owner
	tr.queue = []bpftcp.Event{connect, tcpEvent(7, bpftcp.SynSent, bpftcp.Established, "127.0.0.1", 40000, "127.0.0.2", 80)}
	var b store.Batch
	r.applyTCP(&b)
	c := tr.conns[7]
	if c == nil || !c.born {
		t.Fatalf("connection not tracked as born: %+v", c)
	}
	// A sample's read: 1,000 bytes sent, 300 received so far.
	tr.countTraffic(c, bpftcp.Traffic{BytesAcked: 1000, BytesReceived: 300, SegsOut: 4, SegsIn: 3}, 1000)
	r.trafficRows(1000, &b)
	if len(b.ProcNet) != 1 || len(b.NetPairs) != 1 {
		t.Fatalf("first interval: %+v %+v", b.ProcNet, b.NetPairs)
	}
	key := r.procKeyOf(owner)
	p := b.ProcNet[0]
	if p.PID != 100 || p.StartTime != key.start || p.Family != 4 || p.TxBytes != 1000 || p.RxBytes != 300 || p.TxSegs != 4 || p.RxSegs != 3 {
		t.Errorf("first interval: %+v", p)
	}
	if lo, err := net.InterfaceByName("lo"); err == nil && p.IfName != store.NameOf(lo.Name) {
		t.Errorf("device %q, want lo", p.IfName)
	}
	// The close brings the rest; a read with nothing moved writes nothing.
	b = store.Batch{}
	tr.countTraffic(c, bpftcp.Traffic{BytesAcked: 1000, BytesReceived: 300, SegsOut: 4, SegsIn: 3}, 1500)
	closeEv := tcpEvent(7, bpftcp.Established, bpftcp.Close, "127.0.0.1", 40000, "127.0.0.2", 80)
	closeEv.HasTraffic, closeEv.Traffic = true, bpftcp.Traffic{BytesAcked: 5000, BytesReceived: 400, SegsOut: 9, SegsIn: 6}
	tr.queue = []bpftcp.Event{closeEv}
	r.applyTCP(&b)
	r.trafficRows(2000, &b)
	if len(b.ProcNet) != 1 || b.ProcNet[0].TxBytes != 4000 || b.ProcNet[0].RxBytes != 100 || b.ProcNet[0].TxSegs != 5 {
		t.Errorf("second interval: %+v", b.ProcNet)
	}
	b = store.Batch{}
	r.trafficRows(3000, &b)
	if len(b.ProcNet)+len(b.NetPairs) != 0 {
		t.Errorf("idle interval wrote rows: %+v %+v", b.ProcNet, b.NetPairs)
	}

	// Adopted from a keyframe (open before the run, owner unknown): the
	// first read is its baseline, the second counts.
	tr.pendingDump = []sockdiag.Socket{{Proto: "tcp", Family: 4, State: 1, LAddr: netip.MustParseAddr("127.0.0.1"), LPort: 30000,
		RAddr: netip.MustParseAddr("127.0.0.3"), RPort: 5000, Inode: 99}}
	tr.dumpStart = 3000
	b = store.Batch{}
	r.keyframe(&b)
	k := tr.byInode[99]
	if k == nil || k.born {
		t.Fatalf("keyframe connection: %+v", k)
	}
	tr.countTraffic(k, bpftcp.Traffic{BytesAcked: 1 << 40, BytesReceived: 1 << 41}, 3000)
	r.trafficRows(3000, &b)
	if len(b.ProcNet) != 0 {
		t.Errorf("bytes from before the run counted: %+v", b.ProcNet)
	}
	tr.countTraffic(k, bpftcp.Traffic{BytesAcked: 1<<40 + 10, BytesReceived: 1<<41 + 20, SegsOut: 1, SegsIn: 2}, 4000)
	r.trafficRows(4000, &b)
	if len(b.ProcNet) != 1 || b.ProcNet[0].PID != 0 || b.ProcNet[0].StartTime != 0 || b.ProcNet[0].TxBytes != 10 || b.ProcNet[0].RxBytes != 20 {
		t.Errorf("adopted connection: %+v", b.ProcNet)
	}
	// Counters going back: another socket at that inode; no row.
	b = store.Batch{}
	tr.countTraffic(k, bpftcp.Traffic{BytesAcked: 5}, 5000)
	r.trafficRows(5000, &b)
	if len(b.ProcNet) != 0 {
		t.Errorf("counters going back counted: %+v", b.ProcNet)
	}

	// A keyframe's dump is a read: its counters are counted, no walk of its
	// own, and the spacing restarts.
	r.sockSource = "sock_diag"
	tr.traffic.every, tr.traffic.skip = 2, 0
	b = store.Batch{}
	ka := sockdiag.Socket{Proto: "tcp", Family: 4, State: 1, LAddr: netip.MustParseAddr("127.0.0.1"), LPort: 30000,
		RAddr: netip.MustParseAddr("127.0.0.3"), RPort: 5000, Inode: 99, HasTraffic: true, Traffic: sockdiag.Traffic{BytesAcked: 105}}
	reads := tr.traffic.reads
	r.readTraffic(6000, []sockdiag.Socket{ka}, false, &b)
	r.trafficRows(6000, &b)
	if len(b.ProcNet) != 1 || b.ProcNet[0].TxBytes != 100 || tr.traffic.reads != reads+1 || tr.traffic.skip != 2 {
		t.Errorf("keyframe read: %+v, reads %d, skip %d", b.ProcNet, tr.traffic.reads-reads, tr.traffic.skip)
	}
	// Spaced out: the next two samples do not read, unless forced.
	r.readTraffic(7000, nil, false, &b)
	if tr.traffic.reads != reads+1 || tr.traffic.skip != 1 {
		t.Errorf("skipped sample read: reads %d, skip %d", tr.traffic.reads-reads, tr.traffic.skip)
	}
	r.readTraffic(8000, nil, true, &b)
	if tr.traffic.reads != reads+2 {
		t.Errorf("forced sample did not read")
	}
}

// One slow read does not space the reads out; trafficSlowReads in a row do,
// and a fast one ends it.
func TestTrafficSpace(t *testing.T) {
	s := newTrafficSums()
	const fast, slow = 8 * time.Millisecond, 30 * time.Millisecond
	for i, c := range []struct {
		d    time.Duration
		want int
	}{{fast, 0}, {slow, 0}, {fast, 0}, {slow, 0}, {slow, 0}, {fast, 0}, {slow, 0}, {slow, 0}, {slow, 2}, {slow, 2},
		{45 * time.Millisecond, 4}, {fast, 0}, {slow, 0}} {
		if s.space(c.d); s.every != c.want || s.skip != c.want {
			t.Errorf("read %d (%v): every %d, skip %d, want %d", i, c.d, s.every, s.skip, c.want)
		}
	}
}

func TestTrafficSkip(t *testing.T) {
	for _, c := range []struct {
		d    time.Duration
		want int
	}{{0, 0}, {8 * time.Millisecond, 0}, {11 * time.Millisecond, 0}, {15 * time.Millisecond, 0}, {16 * time.Millisecond, 1},
		{20 * time.Millisecond, 1}, {30 * time.Millisecond, 2}, {45 * time.Millisecond, 4}, {time.Second, trafficMaxSkip}} {
		if got := trafficSkip(c.d); got != c.want {
			t.Errorf("trafficSkip(%v) = %d, want %d", c.d, got, c.want)
		}
	}
}
