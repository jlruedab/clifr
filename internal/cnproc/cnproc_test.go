package cnproc

import (
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func msg(what uint32, ts uint64, data ...uint32) []byte {
	ne := binary.NativeEndian
	b := make([]byte, nlHdrLen+cnMsgLen+16+4*len(data))
	ne.PutUint32(b[0:], uint32(len(b)))
	c := b[nlHdrLen:]
	ne.PutUint32(c[0:], cnIdxProc)
	ne.PutUint32(c[4:], cnValProc)
	p := c[cnMsgLen:]
	ne.PutUint32(p[0:], what)
	ne.PutUint64(p[8:], ts)
	for i, d := range data {
		ne.PutUint32(p[16+4*i:], d)
	}
	return b
}

func TestParse(t *testing.T) {
	var b []byte
	b = append(b, msg(evFork, 100, 10, 10, 20, 20)...)          // process fork
	b = append(b, msg(evFork, 101, 10, 10, 21, 20)...)          // thread creation: dropped
	b = append(b, msg(evExec, 102, 20, 20)...)                  // exec
	b = append(b, msg(evExit, 103, 21, 20, 0, 17)...)           // thread exit: dropped
	b = append(b, msg(evExit, 104, 20, 20, 256, 17, 10, 10)...) // process exit
	b = append(b, msg(0x200, 105, 20, 20)...)                   // comm change: ignored
	got := Parse(b)
	want := []Event{
		{Kind: Fork, PID: 20, ParentPID: 10, TimestampNS: 100},
		{Kind: Exec, PID: 20, TimestampNS: 102},
		{Kind: Exit, PID: 20, TimestampNS: 104, ExitCode: 256},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: got %+v want %+v", i, got[i], want[i])
		}
	}
}

// TestExitStatus: the exit event's code is a wait status (code << 8, or the
// signal in the low 7 bits; 0x80 is the core-dump flag).
func TestExitStatus(t *testing.T) {
	for _, c := range []struct {
		status    uint32
		code, sig int
	}{{0, 0, 0}, {3 << 8, 3, 0}, {255 << 8, 255, 0}, {9, 0, 9}, {0x80 | 11, 0, 11}} {
		if code, sig := (Event{Kind: Exit, ExitCode: c.status}).ExitStatus(); code != c.code || sig != c.sig {
			t.Errorf("status %#x: code %d signal %d, want %d %d", c.status, code, sig, c.code, c.sig)
		}
	}
}

func TestListed(t *testing.T) {
	f := filepath.Join(t.TempDir(), "connector")
	if !listed(f) {
		t.Error("no file: not known, so not refused")
	}
	for text, want := range map[string]bool{
		"Name            ID\ncn_proc         1:1\n":                       true,
		"Name            ID\n":                                            false, // Raspberry Pi OS
		"Name            ID\ncn_other        11:1\nw1              3:1\n": false,
	} {
		os.WriteFile(f, []byte(text), 0o644)
		if got := listed(f); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
}

// TestListenLive (root): the kernel acknowledges, and a process's events come.
func TestListenLive(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (CAP_NET_ADMIN)")
	}
	t0 := time.Now()
	l, err := Listen()
	if errors.Is(err, ErrUnsupported) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if d := time.Since(t0); d > time.Second {
		t.Errorf("Listen took %v", d)
	}
	cmd := exec.Command("/bin/sh", "-c", "exit 3")
	cmd.Run()
	got := map[Kind]bool{}
	buf := make([]byte, 64<<10)
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline) && len(got) < 3; {
		evs, err := l.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range evs {
			if e.PID == cmd.Process.Pid {
				got[e.Kind] = true
			}
		}
	}
	if len(got) < 3 {
		t.Errorf("events of the child: %v", got)
	}
}
