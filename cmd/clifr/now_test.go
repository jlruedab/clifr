package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"clifr/internal/live"
)

func TestNow(t *testing.T) {
	dir, at := testRecording(t)
	var ans live.Result
	var asked live.Request
	n := 0
	sock := filepath.Join(t.TempDir(), "s")
	l, err := live.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	s := &live.Server{DataDir: dir, Logf: func(string, ...any) {}, Now: func(_ context.Context, r live.Request) (live.Result, error) {
		asked = r
		n++
		return ans, nil
	}}
	srv := s.HTTPServer()
	go srv.Serve(l)
	defer srv.Close()
	t.Setenv("CLIFR_LIVE_SOCKET", sock)
	t.Setenv("CLIFR_UNTIL", "2020-01-01") // --now ignores it

	ts := at.UnixMilli()
	want, _ := capture(t, "--data-dir", dir, "--plain", "--at", at.Format("2006-01-02 15:04:05"), "ps aux")
	ans = live.Result{SampleMS: ts}
	got, err := capture(t, "--data-dir", dir, "--plain", "--now", "ps aux")
	if err != nil || got != want || got == "" || asked != (live.Request{}) {
		t.Errorf("ps: %v, asked %+v\n got %q\nwant %q", err, asked, got, want)
	}
	if e := captureErr(t, "--data-dir", dir, "--plain", "--now", "lsof"); !strings.Contains(e, "# time: now, ") || asked != (live.Request{Files: true, Sockets: true}) {
		t.Errorf("lsof asked %+v:\n%s", asked, e)
	}
	for cmd, want := range map[string]live.Request{"ss -tn": {Sockets: true}, "ss -tnp": {Files: true, Sockets: true},
		"netstat -tnp": {Files: true, Sockets: true}, "ps aux": {}} {
		if _, err := capture(t, "--data-dir", dir, "--plain", "--now", cmd); err != nil || asked != want {
			t.Errorf("%s asked %+v, want %+v (%v)", cmd, asked, want, err)
		}
	}
	if e := captureErr(t, "--data-dir", dir, "--plain", "--now", "--since", "2000-01-01", "events"); !strings.Contains(e, " .. now, ") {
		t.Errorf("a range to now:\n%s", e)
	}
	ans.Refused = "a flood"
	if e := captureErr(t, "--data-dir", dir, "--plain", "--now", "ps aux"); !strings.Contains(e, "warning: not as of now: clifrd refused a sample (a flood)") {
		t.Errorf("refused:\n%s", e)
	}

	before := n
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--now", "--at", "12:00", "ps"}, "a time of its own"},
		{[]string{"--now", "--since", "12:00", "--until", "13:00", "ps"}, "a time of its own"},
		{[]string{"--now", "info"}, "not for clifr info"},
		{[]string{"--now", "tui"}, "not for clifr tui"},
		{[]string{"--now", "ps", "--nonsense"}, "nonsense"},
	} {
		if _, err := capture(t, append([]string{"--data-dir", dir}, c.args...)...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}
	if n != before {
		t.Errorf("refused command lines asked clifrd %d times", n-before)
	}
	if _, err := capture(t, "--data-dir", t.TempDir(), "--now", "ps"); err == nil || !strings.Contains(err.Error(), "records to "+dir) {
		t.Errorf("another data directory: %v", err)
	}
	ans = live.Result{Refused: "a flood"}
	if _, err := capture(t, "--data-dir", dir, "--now", "ps"); err == nil || !strings.Contains(err.Error(), "has written none") {
		t.Errorf("nothing on disk: %v", err)
	}
}
