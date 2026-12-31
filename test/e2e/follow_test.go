//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type followEvent struct {
	TS     int64  `json:"ts_ms"`
	Kind   string `json:"kind"`
	PID    int    `json:"pid"`
	Detail string `json:"detail"`
	Cmd    string `json:"command"`
}

func (e followEvent) key() string {
	k := fmt.Sprint(e.TS, " ", e.Kind, " ", e.PID)
	switch e.Kind {
	case "start", "exit", "oom":
		return k
	}
	return k + " " + e.Detail
}

// TestFollow: clifr events --follow shows what the recording then holds,
// each event once: from now on, and joined to the past (--since) while
// processes and connections come and go, with readers that never read and
// readers that connect in a loop. Then a flood of processes: the readers
// that keep up or not, clifrd goes on recording.
func TestFollow(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: sudo go test -tags e2e ./test/e2e")
	}
	dir := t.TempDir()
	buildBins(t, dir)
	clifr, data, sock := filepath.Join(dir, "clifr"), filepath.Join(dir, "data"), filepath.Join(dir, "live.sock")
	rec := exec.Command(filepath.Join(dir, "clifrd"), recorderArgs("--config", "/dev/null", "--protect-files=false", "--data-dir", data,
		"--interval", "5s", "--flush-interval", "20s", "--live-socket", sock)...)
	recLog, _ := os.Create(filepath.Join(dir, "recorder.log"))
	rec.Stdout, rec.Stderr = recLog, recLog
	if err := rec.Start(); err != nil {
		t.Fatal(err)
	}
	defer rec.Process.Kill()
	fail := func(format string, a ...any) {
		t.Helper()
		b, _ := os.ReadFile(recLog.Name())
		t.Fatalf(format+"\nrecorder:\n%s", append(a, b)...)
	}
	for range 100 {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(6 * time.Second) // past the first samples
	begin := time.Now()

	const all = "start,exit,oom,mount,unmount,remount,unit,skipped,guard,tcp"
	command := func(args ...string) *exec.Cmd {
		cmd := exec.Command(clifr, append([]string{"--data-dir", data, "--plain", "--json"}, args...)...)
		cmd.Env = append(os.Environ(), "CLIFR_LIVE_SOCKET="+sock)
		return cmd
	}
	type follower struct {
		name     string
		cmd      *exec.Cmd
		out, err bytes.Buffer
	}
	follow := func(name string, args ...string) *follower {
		f := &follower{name: name, cmd: command(args...)}
		f.cmd.Stdout, f.cmd.Stderr = &f.out, &f.err
		if err := f.cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return f
	}
	fs := []*follower{follow("from now", "events -f --type "+all)}

	// Activity: programs that end by themselves, fail, are killed; a script
	// that execs; connections, refused ones too; a mount.
	stop, idle := make(chan struct{}), make(chan struct{})
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	go func() {
		defer close(idle)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			exec.Command("true").Run()
			exec.Command("sh", "-c", "exec sleep 0.01").Run()
			k := exec.Command("sleep", "77")
			if k.Start() == nil {
				k.Process.Kill()
				k.Wait()
			}
			if c, err := net.Dial("tcp4", l.Addr().String()); err == nil {
				c.Close()
			}
			if c, err := net.Dial("tcp4", "127.0.0.1:9"); err == nil {
				c.Close()
			}
			if i%50 == 0 {
				m := filepath.Join(dir, "m")
				os.MkdirAll(m, 0o755)
				if syscall.Mount("t", m, "tmpfs", 0, "") == nil {
					time.Sleep(200 * time.Millisecond) // or the table never shows it
					syscall.Unmount(m, 0)
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	// Two readers that never read.
	for range 2 {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprint(c, "GET /v1/events HTTP/1.1\r\nHost: x\r\n\r\n")
	}
	// One that comes and goes.
	loops := make(chan int, 1)
	go func() {
		n := 0
		for {
			select {
			case <-stop:
				loops <- n
				return
			default:
			}
			if c, err := net.Dial("unix", sock); err == nil {
				fmt.Fprint(c, "GET /v1/events HTTP/1.1\r\nHost: x\r\n\r\n")
				bufio.NewReader(c).ReadString('\n')
				c.Close()
				n++
			}
		}
	}()
	// Two joins, so that one waits for the 10 s between samples on request.
	time.Sleep(3 * time.Second)
	fs = append(fs, follow("join 1", "--since", "5 seconds ago", "events -f --type "+all))
	time.Sleep(4 * time.Second)
	fs = append(fs, follow("join 2", "--since", "8 seconds ago", "events -f --type "+all))
	time.Sleep(12 * time.Second)
	close(stop)
	<-idle
	end := time.Now()
	t.Logf("%d readers came and went", <-loops)
	time.Sleep(1500 * time.Millisecond) // a second is what an event takes at most

	// The flood: 4 x "true" as fast as they go, one reader stopped.
	// 64,000 events: more than its queue in clifrd (32,768) and the socket's
	// buffers hold (40,000 once fitted, on Ubuntu 22.04).
	stopped := follow("stopped", "events -f")
	time.Sleep(500 * time.Millisecond)
	stopped.cmd.Process.Signal(syscall.SIGSTOP)
	flood := exec.Command("sh", "-c", `for i in 1 2 3 4; do (n=0; while [ $n -lt 8000 ]; do /bin/true; n=$((n+1)); done) & done; wait`)
	if err := flood.Run(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	stopped.cmd.Process.Signal(syscall.SIGCONT)
	time.Sleep(2 * time.Second)

	rec.Process.Signal(syscall.SIGTERM)
	if err := rec.Wait(); err != nil {
		fail("clifrd: %v", err)
	}
	for _, f := range append(fs, stopped) {
		if err := f.cmd.Wait(); err == nil || !strings.Contains(f.err.String(), "clifrd stopped") {
			fail("%s: %v\n%s", f.name, err, f.err.String())
		}
	}
	parse := func(name string, b []byte) (evs []followEvent) {
		for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
			var e followEvent
			if err := json.Unmarshal(l, &e); err != nil {
				t.Fatalf("%s: %q: %v", name, l, err)
			}
			evs = append(evs, e)
		}
		return evs
	}
	const layout = "2006-01-02 15:04:05"
	out, err := command("--since", begin.Add(-10*time.Second).Format(layout), "events --type "+all).Output()
	if err != nil {
		t.Fatal(err)
	}
	recorded := parse("recorded", out)
	once := map[string]bool{}
	for _, e := range recorded {
		if once[e.key()] {
			t.Errorf("recorded twice: %+v", e)
		}
		once[e.key()] = true
	}
	for i, f := range fs {
		from := begin.Add(500 * time.Millisecond).UnixMilli()
		if i > 0 {
			from = begin.UnixMilli() // the past, too
		}
		evs, n := parse(f.name, f.out.Bytes()), map[string]int{}
		kinds := map[string]int{}
		for _, e := range evs {
			n[e.key()]++
			if n[e.key()] == 2 {
				t.Errorf("%s: twice: %+v", f.name, e)
			}
		}
		missing, inRec := 0, map[string]bool{}
		for _, e := range recorded {
			inRec[e.key()] = true
			if e.TS < from || e.TS > end.UnixMilli() {
				continue
			}
			kinds[e.Kind]++
			if n[e.key()] == 0 {
				if missing++; missing <= 5 {
					t.Errorf("%s: missing: %+v", f.name, e)
				}
			}
		}
		extra := 0
		for _, e := range evs {
			if e.TS >= from && e.TS <= end.UnixMilli() && !inRec[e.key()] {
				if extra++; extra <= 5 {
					t.Errorf("%s: not in the recording: %+v", f.name, e)
				}
			}
		}
		t.Logf("%s: %d events followed; recorded in the activity: %v; %d missing, %d extra", f.name, len(evs), kinds, missing, extra)
		for _, k := range []string{"start", "exit", "tcp", "mount", "unmount"} {
			if kinds[k] == 0 {
				t.Errorf("no %s event recorded: the test did not test it", k)
			}
		}
	}
	if strings.Contains(fs[0].out.String(), `"kind":"lost"`) {
		t.Error("a reader that kept up lost events in the flood")
	}
	// A start is named by its program, not by the shell it was forked from.
	named := 0
	for _, e := range parse("from now", fs[0].out.Bytes()) {
		if e.Kind == "start" && strings.HasPrefix(e.Cmd, "sleep 77") {
			named++
		}
	}
	if named < 50 {
		t.Errorf("%d starts of sleep 77", named)
	}
	evs := parse("stopped", stopped.out.Bytes())
	lost := ""
	for _, e := range evs {
		if e.Kind == "lost" {
			lost = e.Detail
		}
	}
	t.Logf("the stopped reader got %d events; %s", len(evs), lost)
	if lost == "" {
		t.Error("the stopped reader was not told what it missed")
	}
	b, _ := os.ReadFile(recLog.Name())
	if n := strings.Count(string(b), "follows the events"); n > 10 {
		t.Errorf("%d log lines about readers", n)
	}
}
