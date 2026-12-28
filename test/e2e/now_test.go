//go:build e2e

package e2e

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestNow: clifr --now shows what began after the last sample, walk and
// flush: a process, its open file, its UDP socket with its owner. The
// recorder's own intervals are far too long to have recorded them.
func TestNow(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: sudo go test -tags e2e ./test/e2e")
	}
	dir := t.TempDir()
	buildBins(t, dir)
	clifr, data, sock := filepath.Join(dir, "clifr"), filepath.Join(dir, "data"), filepath.Join(dir, "live.sock")
	rec := exec.Command(filepath.Join(dir, "clifrd"), recorderArgs("--config", "/dev/null", "--protect-files=false", "--data-dir", data,
		"--interval", "10m", "--fd-interval", "1h", "--flush-interval", "1h", "--live-socket", sock)...)
	recLog, _ := os.Create(filepath.Join(dir, "recorder.log"))
	rec.Stdout, rec.Stderr = recLog, recLog
	if err := rec.Start(); err != nil {
		t.Fatal(err)
	}
	defer rec.Process.Kill()
	for range 100 {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(5 * time.Second) // past the first sample

	// This test process is the subject: a file and a UDP socket opened now,
	// and a child started now.
	f, err := os.Create(filepath.Join(dir, "opened-just-now"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	u, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	child := exec.Command("sleep", "60")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { child.Process.Kill(); child.Wait() }()

	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(clifr, append([]string{"--data-dir", data, "--plain", "--now"}, args...)...)
		cmd.Env = append(os.Environ(), "CLIFR_LIVE_SOCKET="+sock)
		out, err := cmd.CombinedOutput()
		if err != nil {
			b, _ := os.ReadFile(recLog.Name())
			t.Fatalf("clifr --now %v: %v\n%s\nrecorder:\n%s", args, err, out, b)
		}
		return string(out)
	}
	start := time.Now()
	if out := run("ps -o pid,args -p " + strconv.Itoa(child.Process.Pid)); !strings.Contains(out, "sleep 60") {
		t.Errorf("ps does not show the process started just now:\n%s", out)
	}
	me := strconv.Itoa(os.Getpid())
	if out := run("lsof -p " + me); !strings.Contains(out, "/opened-just-now") {
		t.Errorf("lsof does not show the file opened just now:\n%s", out)
	}
	port := strconv.Itoa(u.LocalAddr().(*net.UDPAddr).Port)
	if out := run("ss -lunp"); !strings.Contains(out, "127.0.0.1:"+port) || !strings.Contains(out, "pid="+me+",") {
		t.Errorf("ss does not show the UDP socket opened just now with its owner:\n%s", out)
	}
	t.Logf("three commands in %s", time.Since(start).Round(time.Millisecond))
	rec.Process.Signal(syscall.SIGTERM)
	if err := rec.Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sock); err == nil {
		t.Error("the socket is left after a clean stop")
	}
}
