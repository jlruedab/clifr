package query

import (
	"net/netip"
	"slices"
	"testing"

	"clifr/internal/store"
	"clifr/internal/testrec"
)

// TestConnsAtSameAddresses: rows that share addresses at a moment give one
// row, the same whatever order they are loaded in (2026-11-21: a busy
// recording gave a different ss and netstat at every run). A connection
// whose close was missed is still open in the data when a newer one reuses
// its addresses: the newer one is shown.
func TestConnsAtSameAddresses(t *testing.T) {
	ip := func(s string) store.Addr { return store.AddrOf(netip.MustParseAddr(s)) }
	conn := func(id int64, pid int32, rport uint16, open, closeTS int64) store.TCPConn {
		return store.TCPConn{ID: id, PID: pid, StartTime: 900, FD: 5, Family: 4, LAddr: ip("127.0.0.1"), LPort: 30000,
			RAddr: ip("127.0.0.2"), RPort: rport, OpenTS: open, CloseTS: closeTS, LastSeen: 9000, FirstState: 1,
			Source: store.SrcEBPF}
	}
	lingering := conn(5, 11, 4003, 1000, 2000)
	lingering.LingerState, lingering.LingerUntil = 6, 9000 // TIME-WAIT until 9000
	rows := []store.TCPConn{
		conn(1, 10, 4001, 1000, 8000), // close missed, seen gone at 8000
		conn(2, 11, 4001, 3000, 0),    // the addresses reused: the live one
		conn(3, 10, 4002, 1000, 8000),
		conn(4, 11, 4002, 1000, 0), // same open time: the higher id
		lingering,
		conn(6, 12, 4003, 4000, 0), // reuses the time-wait's addresses
	}
	want := []string{"4001 11 ESTAB", "4002 11 ESTAB", "4003 12 ESTAB"}
	for _, order := range [][]int{{0, 1, 2, 3, 4, 5}, {5, 4, 3, 2, 1, 0}, {1, 0, 3, 2, 5, 4}} {
		var b store.Batch
		b.Sample.TS = 1000
		for _, i := range order {
			b.TCPConns = append(b.TCPConns, rows[i])
		}
		db := testrec.Open(t, nil, &b, &store.Batch{Sample: store.Sample{TS: 9000}})
		for range 3 {
			got, _, err := ConnsAt(db, 5000, "tcp", SockFilter{})
			if err != nil {
				t.Fatal(err)
			}
			var s []string
			for _, r := range got {
				pid := 0
				if len(r.Owners) > 0 {
					pid = r.Owners[0].PID
				}
				s = append(s, fmtPort(int(r.RPort))+" "+fmtPort(pid)+" "+r.State)
			}
			if !slices.Equal(s, want) {
				t.Fatalf("order %v: got %v, want %v", order, s, want)
			}
		}
	}
}

// TestConnsAtFinWait2TimeWait: a time-wait socket left in FIN_WAIT2 by an
// orphaned close is FIN-WAIT-2 until the peer's FIN (a FIN_WAIT2 -> TIME_WAIT
// transition after the close), then TIME-WAIT.
func TestConnsAtFinWait2TimeWait(t *testing.T) {
	ip := func(s string) store.Addr { return store.AddrOf(netip.MustParseAddr(s)) }
	c := store.TCPConn{ID: 1, Family: 4, LAddr: ip("127.0.0.1"), LPort: 30000, RAddr: ip("127.0.0.2"), RPort: 80,
		OpenTS: 1000, CloseTS: 2000, LastSeen: 2000, FirstState: 1, FinalState: 5, LingerState: 5, LingerUntil: 65000,
		FD: -1, Source: store.SrcEBPF}
	var b store.Batch
	b.Sample.TS = 1000
	b.TCPConns = []store.TCPConn{c}
	b.TCPTrans = []store.TCPTransition{
		{ConnID: 1, TS: 1500, Seq: 1, Old: 1, New: 4}, {ConnID: 1, TS: 1600, Seq: 2, Old: 4, New: 5},
		{ConnID: 1, TS: 2000, Seq: 3, Old: 5, New: 7}, {ConnID: 1, TS: 5000, Seq: 4, Old: 5, New: 6},
	}
	db := testrec.Open(t, nil, &b, &store.Batch{Sample: store.Sample{TS: 9000}})
	for at, want := range map[int64]string{1700: "FIN-WAIT-2", 3000: "FIN-WAIT-2", 5000: "TIME-WAIT", 60000: "TIME-WAIT"} {
		got, _, err := ConnsAt(db, at, "tcp", SockFilter{})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].State != want {
			t.Errorf("at %d: %+v, want %s", at, got, want)
		}
	}
}

// TestConnListAcrossRuns: every recorder run writes its own row for a
// process alive in it; a connection of that process is listed once over a
// window with both runs (ss --list printed it once per run).
func TestConnListAcrossRuns(t *testing.T) {
	ip := func(s string) store.Addr { return store.AddrOf(netip.MustParseAddr(s)) }
	end1 := int64(5000)
	var b store.Batch
	b.Sample.TS = 1000
	b.ProcInserts = []store.ProcRow{
		{ID: 1_000_000_001, StartTime: 500, PID: 42, Comm: "chrome", FirstSeen: 1000, LastSeen: &end1, Source: "sample"},
		{ID: 6_000_000_001, StartTime: 500, PID: 42, Comm: "chrome", FirstSeen: 6000, Source: "sample"},
	}
	b.TCPConns = []store.TCPConn{{ID: 1, PID: 42, StartTime: 500, FD: 5, Family: 4, LAddr: ip("127.0.0.1"), LPort: 30000,
		RAddr: ip("127.0.0.2"), RPort: 443, OpenTS: 7000, CloseTS: 7100, LastSeen: 7100, FirstState: 1, FinalState: 4,
		Source: store.SrcEBPF}}
	db := testrec.Open(t, nil, &b, &store.Batch{Sample: store.Sample{TS: 9000}})
	got, err := ConnList(db, 1000, 9000, SockFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Errorf("%d rows, want 1: %+v", len(got), got)
	}
}
