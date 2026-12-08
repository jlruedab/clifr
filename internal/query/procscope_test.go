package query

import (
	"fmt"
	"strings"
	"testing"

	"clifr/internal/store"
	"clifr/internal/testrec"
)

// A process clifrd never sampled takes its nearest sampled ancestor's cgroup
// and mount namespace, not through PID 1.
func TestProcScope(t *testing.T) {
	svc := "0::/system.slice/web.service\n"
	ctr := "0::/system.slice/docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope\n"
	ns := func(mnt uint32) (n [7]uint32) { n[2] = mnt; return n }
	db := testrec.Open(t, nil, &store.Batch{Sample: store.Sample{TS: 5000},
		ProcInserts: []store.ProcRow{
			{ID: 1, PID: 100, PPID: 1, StartTime: 100, FirstSeen: 1000, Comm: "web", Cgroup: svc, NS: ns(4026531841)},
			{ID: 2, PID: 200, PPID: 100, StartTime: 2000, FirstSeen: 2000, Comm: "sh", Source: "ebpf"},
			{ID: 3, PID: 201, PPID: 200, StartTime: 2100, FirstSeen: 2100, Comm: "curl", Source: "ebpf"},
			{ID: 4, PID: 300, PPID: 1, StartTime: 2200, FirstSeen: 2200, Comm: "oneshot", Source: "ebpf"},
			{ID: 5, PID: 400, PPID: 1, StartTime: 300, FirstSeen: 1000, Comm: "app", Cgroup: ctr, NS: ns(4026532500)},
		}})
	sc, err := LoadProcScope(db, 1000, 5000)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		pid       int
		cgroup    string
		mnt       int64
		inherited bool
	}{{100, svc, 4026531841, false}, {201, svc, 4026531841, true}, {300, "", -1, false}, {400, ctr, 4026532500, false}} {
		got := sc.Of(c.pid, 3000)
		if got.Cgroup != c.cgroup || got.MntNS != c.mnt || got.Inherited != c.inherited {
			t.Errorf("pid %d: %+v, want %q %d %v", c.pid, got, c.cgroup, c.mnt, c.inherited)
		}
	}
	ctrTest, _, err := ContainerFilter(db, 1000, 5000, "0123456789ab")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		f    ScopeFilter
		pids string // kept of 100 201 300 400
		n    ScopeCount
	}{
		{ScopeFilter{Cgroup: "/system.slice/web.service"}, "100 201", ScopeCount{2, 1, 1}},
		{ScopeFilter{Cgroup: "/system.slice"}, "100 201 400", ScopeCount{3, 1, 1}},
		{ScopeFilter{Cgroup: "/system.slice/web"}, "", ScopeCount{0, 0, 1}},
		{ScopeFilter{MntNS: 4026532500}, "400", ScopeCount{1, 0, 1}},
		{ScopeFilter{Container: ctrTest}, "400", ScopeCount{1, 0, 1}},
	} {
		var n ScopeCount
		var kept []string
		for _, pid := range []int{100, 201, 300, 400} {
			if c.f.Keep(sc, pid, 3000, &n) {
				kept = append(kept, fmt.Sprint(pid))
			}
		}
		if got := join(kept); got != c.pids || n != c.n {
			t.Errorf("%+v: kept %q %+v, want %q %+v", c.f, got, n, c.pids, c.n)
		}
	}
	for v, want := range map[string]int64{"4026531841": 4026531841, "mnt:[4026531841]": 4026531841} {
		if n, err := ParseMntNS(v); err != nil || n != want {
			t.Errorf("ParseMntNS(%q) = %d, %v", v, n, err)
		}
	}
	if _, err := ParseMntNS("abc"); err == nil {
		t.Error("ParseMntNS(abc): no error")
	}
}

func join(s []string) string { return strings.Join(s, " ") }
