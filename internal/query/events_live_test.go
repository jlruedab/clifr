package query

import (
	"fmt"
	"net/netip"
	"regexp"
	"testing"

	"clifr/internal/live"
	"clifr/internal/store"
	"clifr/internal/testrec"
)

// Units and TCP connections in events: a unit's state against the one
// before the range, tcp only when asked for, and an event followed live as
// the recording gives it.
func TestEventsUnitTCP(t *testing.T) {
	ip := func(s string) store.Addr { return store.AddrOf(netip.MustParseAddr(s)) }
	unit := func(ts int64, action, name, active, sub string) store.UnitRow {
		return store.UnitRow{TS: ts, Action: action, Name: name, Load: "loaded", Active: active, Sub: sub}
	}
	conn := store.TCPConn{ID: 1, PID: 10, StartTime: 900, FD: -1, Family: 4, LAddr: ip("10.0.0.1"), LPort: 4001, RAddr: ip("10.0.0.2"), RPort: 443,
		Direction: store.DirActive, FirstState: 2, FinalState: 4, OpenTS: 1500, CloseTS: 2600, LastSeen: 2600, Source: store.SrcEBPF}
	failed, keyframe, noaddr := conn, conn, conn
	failed.ID, failed.LPort, failed.FinalState, failed.CloseTS = 2, 4002, 2, 1501
	keyframe.ID, keyframe.LPort, keyframe.Source = 3, 4003, store.SrcKeyframe
	noaddr.ID, noaddr.Family = 4, 0
	timewait := keyframe
	timewait.ID, timewait.LPort, timewait.OpenTS, timewait.CloseTS = 5, 4005, 2000, 2000
	db := testrec.Open(t, nil, &store.Batch{Sample: store.Sample{TS: 1000},
		ProcInserts: []store.ProcRow{{ID: 101, PID: 10, StartTime: 900, PPID: 1, Comm: "app", Cmdline: "app -x", Argv0Len: 3, FirstSeen: 400, Source: "sample"}},
		TCPConns:    []store.TCPConn{conn, failed, keyframe, noaddr, timewait},
		Units: []store.UnitRow{unit(500, "present", "a.service", "active", "running"), unit(500, "present", "b.service", "inactive", "dead"),
			unit(800, "change", "b.service", "active", "running"),  // before the range
			unit(1500, "change", "a.service", "active", "running"), // only its job changed
			unit(1600, "change", "b.service", "failed", "failed"),  //
			unit(1700, "change", "c.scope", "active", "running"),   // new
			unit(1800, "gone", "c.scope", "active", "running")},    //
	}, &store.Batch{Sample: store.Sample{TS: 5000}})
	texts := func(kinds map[string]bool, re *regexp.Regexp) string {
		t.Helper()
		evs, err := Events(db, 1000, 4000, re, kinds)
		if err != nil {
			t.Fatal(err)
		}
		s := ""
		for _, e := range evs {
			s += fmt.Sprintf("%d %s %s\n", e.TS, e.Kind, e.Detail)
		}
		return s
	}
	units := `1600 unit b.service: failed (failed), was active (running)
1700 unit c.scope: active (running)
1800 unit c.scope: gone, was active (running)
`
	if got := texts(nil, nil); got != units {
		t.Errorf("by default:\n%s", got)
	}
	tcp := `1500 tcp connect 10.0.0.1:4001 -> 10.0.0.2:443
1500 tcp connect 10.0.0.1:4002 -> 10.0.0.2:443
1501 tcp connect failed 10.0.0.1:4002 -> 10.0.0.2:443
2600 tcp close 10.0.0.1:4001 -> 10.0.0.2:443
2600 tcp close 10.0.0.1:4003 -> 10.0.0.2:443
`
	if got := texts(map[string]bool{"tcp": true}, regexp.MustCompile("app -x")); got != tcp {
		t.Errorf("tcp:\n%s", got)
	}
	if got := texts(map[string]bool{"tcp": true}, regexp.MustCompile("other")); got != "" {
		t.Errorf("tcp of another command:\n%s", got)
	}

	evs, _ := Events(db, 1000, 1502, nil, map[string]bool{"tcp": true})
	uid := 0
	l := LiveEvent(live.Event{TS: 1501, Kind: "tcp", Exact: true, PID: 10, PPID: 1, UID: &uid, StartMS: 1500, Comm: "app", Cmdline: "app -x",
		Detail: "connect failed 10.0.0.1:4002 -> 10.0.0.2:443", Status: "failed"})
	if r := evs[len(evs)-1]; fmt.Sprintf("%+v %d", noPtr(l), *l.LifeMS) != fmt.Sprintf("%+v %d", noPtr(r), *r.LifeMS) {
		t.Errorf("followed %+v\nrecorded %+v", l, r)
	}
}

func noPtr(e Event) Event { e.LifeMS, e.ExitCode = nil, nil; return e }

func TestLiveEvent(t *testing.T) {
	uid, sig, code := 0, 9, 3
	for _, c := range []struct {
		in   live.Event
		want string // status, sent by, detail
	}{
		{live.Event{Kind: "start", TS: 5, PID: 7, PPID: 1, Comm: "x", Cmdline: "x\ny"}, "||ppid 1: x?y"},
		{live.Event{Kind: "start", PID: 7, PPID: 2, Comm: "kworker/1"}, "||ppid 2: [kworker/1]"},
		{live.Event{Kind: "exit", Exact: true, TS: 1500, StartMS: 1000, PID: 7, Comm: "x", Cmdline: "x", Code: &code}, "3||3 after 500ms: x"},
		{live.Event{Kind: "exit", TS: 1500, StartMS: 1000, PID: 7, Comm: "x", Cmdline: "x"}, "-||between this sample and the next, - after 500ms: x"},
		{live.Event{Kind: "exit", Exact: true, TS: 1500, StartMS: 1000, PID: 7, UID: &uid, Comm: "x", Cmdline: "x", Signal: &sig,
			Killer: &live.Killer{PID: 8, Comm: "kill", Cmdline: "kill -9 7"}}, "SIGKILL|8 (kill, root)|SIGKILL from 8 (kill, root) [kill -9 7] after 500ms: x"},
		{live.Event{Kind: "exit", Exact: true, TS: 1500, StartMS: 1000, PID: 7, Comm: "x", Cmdline: "x", Signal: &sig, OOM: true,
			Killer: &live.Killer{}}, "OOM|the kernel|OOM from the kernel after 500ms: x"},
		{live.Event{Kind: "oom", PID: 7, Comm: "x", Cmdline: "x", RSSKB: 2048}, "RSS 2M||RSS 2048 kB: x"},
		{live.Event{Kind: live.KindLost, N: 12}, "||12 events before this were not shown: they came faster than they were read (they are in the recording)"},
	} {
		e := LiveEvent(c.in)
		if got := e.Status + "|" + e.SentBy + "|" + e.Detail; got != c.want {
			t.Errorf("%+v:\n%s\nwant %s", c.in, got, c.want)
		}
	}
}
