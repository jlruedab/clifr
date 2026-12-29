package main

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"clifr/internal/live"
	"clifr/internal/query"
)

func TestFollowRefused(t *testing.T) {
	t.Setenv("CLIFR_LIVE_SOCKET", t.TempDir()+"/none")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--at", "10:00", "events -f"}, "from now on"},
		{[]string{"--now", "events -f"}, "from now on"},
		{[]string{"--since", "-1h", "--until", "-1m", "events -f"}, "from now on"},
		{[]string{"--host", "x", "events --follow"}, "of this machine"},
		{[]string{"--since", "-1h", "--every", "1m", "events --follow"}, "do not apply"},
		{[]string{"events --follow --type gap"}, "no gaps to report"},
		{[]string{"events --follow --type x"}, "unknown type"},
		{[]string{"events --follow"}, "no clifrd listens"},
	} {
		if err := run(c.args); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}
}

// The join: what the recording printed is not printed again, what came
// before the mark is dropped, the rest follows in order.
func TestFollowJoin(t *testing.T) {
	in := make(chan followed, 10)
	send := func(kind string, ts int64, pid int) {
		in <- followed{ev: live.Event{Kind: kind, TS: ts, PID: pid, Exact: true, Comm: "c", Cmdline: "cmd"}}
	}
	var p followedPast
	send("start", 100, 1) // before the mark: in the recording
	send(live.KindFlushed, 200, 0)
	if err := p.await(in, 1e9); err != nil || p.to != 200 || len(p.early) != 0 {
		t.Fatalf("%+v %v", p, err)
	}
	p.evs = []query.Event{{TS: 100, Kind: "start", PID: 1}, {TS: 190, Kind: "start", PID: 2}}
	send("start", 190, 2) // held for its exec, printed by the recording's part
	send("exit", 195, 2)  // came after the flush
	send("start", 300, 3)
	in <- followed{err: io.EOF}
	var out bytes.Buffer
	outOverride = &out
	defer func() { outOverride = nil }()
	o := followOut{}
	o.known(p)
	if err := o.run(in); err == nil || !strings.Contains(err.Error(), "clifrd stopped") {
		t.Errorf("the end: %v", err)
	}
	var got []string
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		f := strings.Fields(l)
		got = append(got, f[2]+" "+f[3])
	}
	if s := strings.Join(got, ", "); s != "exit 2, start 3" {
		t.Errorf("printed %s", s)
	}
}

func TestFollowKinds(t *testing.T) {
	f := eventFilter{}
	if k := strings.Join(f.liveKinds(), ","); strings.Contains(k, "tcp") || !strings.Contains(k, "unit") {
		t.Errorf("by default %s", k)
	}
	f.kinds = map[string]bool{"tcp": true, "gap": true}
	if k := strings.Join(f.liveKinds(), ","); k != "tcp" {
		t.Errorf("tcp,gap: %s", k)
	}
}
