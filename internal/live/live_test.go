package live

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func serve(t *testing.T, path string, now func(context.Context, Request) (Result, error)) *[]string {
	t.Helper()
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	var logs []string
	srv := (&Server{Version: "v", DataDir: "/data", Now: now, Logf: func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }}).HTTPServer()
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return &logs
}

func TestNow(t *testing.T) {
	path := filepath.Join(t.TempDir(), SocketName)
	var got Request
	logs := serve(t, path, func(_ context.Context, r Request) (Result, error) {
		got = r
		return Result{SampleMS: 5, FilesMS: 4}, nil
	})
	res, err := Now(path, Request{Files: true})
	if err != nil || res != (Result{Version: "v", DataDir: "/data", SampleMS: 5, FilesMS: 4}) || got != (Request{Files: true}) {
		t.Fatalf("%+v %v (asked %+v)", res, err, got)
	}
	if want := fmt.Sprintf("for uid %d, pid %d", os.Getuid(), os.Getpid()); len(*logs) != 1 || !strings.Contains((*logs)[0], want) {
		t.Errorf("log %q, want %q", *logs, want)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o660 {
		t.Errorf("mode %v", st.Mode())
	}
	c := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return net.Dial("unix", path) }}}
	if r, err := c.Get("http://x/v1/now"); err != nil || r.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET: %v %v", r, err)
	}
}

func TestNowErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := Now(filepath.Join(dir, "none"), Request{}); err == nil || !strings.Contains(err.Error(), "no clifrd listens") {
		t.Errorf("no socket: %v", err)
	}
	path := filepath.Join(dir, "s")
	serve(t, path, func(context.Context, Request) (Result, error) { return Result{}, errors.New("clifrd is stopping") })
	if _, err := Now(path, Request{}); err == nil || !strings.Contains(err.Error(), "clifrd is stopping") {
		t.Errorf("server error: %v", err)
	}
	if os.Geteuid() != 0 {
		os.Chmod(path, 0)
		if _, err := Now(path, Request{}); err == nil || !strings.Contains(err.Error(), "clifr group") {
			t.Errorf("no permission: %v", err)
		}
	}
}

// Listen takes over a dead socket only.
func TestListen(t *testing.T) {
	dir := t.TempDir()
	dead := filepath.Join(dir, "dead")
	l, err := net.Listen("unix", dead)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	l2, err := Listen(dead)
	if err != nil {
		t.Fatalf("dead socket: %v", err)
	}
	defer l2.Close()
	if _, err := Listen(dead); err == nil || !strings.Contains(err.Error(), "another clifrd") {
		t.Errorf("socket in use: %v", err)
	}
	file := filepath.Join(dir, "file")
	os.WriteFile(file, []byte("x"), 0o600)
	if _, err := Listen(file); err == nil {
		t.Error("a regular file was replaced")
	}
}

// Idle clients hold at most maxConns connections, for a few seconds.
func TestIdleClients(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	serve(t, path, func(context.Context, Request) (Result, error) { return Result{SampleMS: 1}, nil })
	for range maxConns {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	start := time.Now()
	if _, err := Now(path, Request{}); err != nil {
		t.Errorf("after %s: %v", time.Since(start), err)
	}
}

// A client asking in a loop is slowed down to acceptRate.
func TestAcceptRate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	n := 0
	serve(t, path, func(context.Context, Request) (Result, error) { n++; return Result{SampleMS: 1, Shared: true}, nil })
	start := time.Now()
	for time.Since(start) < 2*time.Second {
		if _, err := Now(path, Request{}); err != nil {
			t.Fatal(err)
		}
	}
	if n < acceptRate || n > 3*acceptRate+2 {
		t.Errorf("%d requests answered in 2 s, want about %d", n, 3*acceptRate)
	}
}
