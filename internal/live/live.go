// Package live is the local socket of a running clifrd: clifr --now asks it
// for a sample and a flush, then reads the recording as always. HTTP over a
// Unix socket that only those who may read the recording can open (root and
// the clifr group); it opens no port.
package live

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"clifr/internal/webconfig"
)

// SocketName is the socket's name in clifrd's runtime directory;
// DefaultSocket is where the installed service has it.
const (
	SocketName    = "live.sock"
	DefaultSocket = "/run/clifr/" + SocketName
)

const (
	maxConns   = 16               // connections at once; more wait in the backlog
	acceptRate = 20               // connections a second, after as many at once
	nowTimeout = 60 * time.Second // a sample and a flush, on a machine in trouble
)

// Request says what a sample on request reads besides processes, TCP
// connections (events) and the system counters.
type Request struct {
	Files   bool // walk every process's open files
	Sockets bool // dump every socket: UDP, queues, traffic counters
}

// Result is the answer: what is on disk now. Times are Unix ms, 0 = none.
type Result struct {
	Version   string `json:"version"`
	DataDir   string `json:"data_dir"`
	SampleMS  int64  `json:"sample_ms"`            // the last sample on disk
	FilesMS   int64  `json:"files_ms,omitempty"`   // the last walk of the open files
	SocketsMS int64  `json:"sockets_ms,omitempty"` // the last dump of every socket
	Shared    bool   `json:"shared,omitempty"`     // a recent request's sample, not a new one
	Refused   string `json:"refused,omitempty"`    // why no sample was taken; the times are the last flush's
}

// Listen opens the socket at path, for the owner and the group of this
// process. A socket nobody listens on (clifrd was killed) is replaced; one in
// use, or another kind of file, is not.
func Listen(path string) (net.Listener, error) {
	if st, err := os.Lstat(path); err == nil {
		if st.Mode().Type() != os.ModeSocket {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			c.Close()
			return nil, fmt.Errorf("%s: another clifrd listens there", path)
		} else if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, err
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		l.Close()
		return nil, err
	}
	return webconfig.LimitListener(&credListener{Listener: l}, maxConns), nil
}

// credListener gives each connection its peer's uid and pid as the remote
// address (http.Request.RemoteAddr), for clifrd's log, and accepts at most
// acceptRate a second: a client asking in a loop got 10,000 answers a second
// and took 80% of a CPU, inside the recorder's quota (2026-12-28).
type credListener struct {
	net.Listener
	next time.Time // when the connections accepted so far are paid for
}

func (l *credListener) Accept() (net.Conn, error) {
	now := time.Now()
	if l.next.Before(now) {
		l.next = now
	}
	l.next = l.next.Add(time.Second / acceptRate)
	if ahead := l.next.Sub(now) - time.Second; ahead > 0 {
		time.Sleep(ahead)
	}
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	who := peer("uid unknown")
	if uc, ok := c.(*net.UnixConn); ok {
		if raw, err := uc.SyscallConn(); err == nil {
			raw.Control(func(fd uintptr) {
				if cr, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); err == nil {
					who = peer(fmt.Sprintf("uid %d, pid %d", cr.Uid, cr.Pid))
				}
			})
		}
	}
	return credConn{c, who}, nil
}

type credConn struct {
	net.Conn
	who peer
}

func (c credConn) RemoteAddr() net.Addr { return c.who }

type peer string

func (p peer) Network() string { return "unix" }
func (p peer) String() string  { return string(p) }

// Server answers on the socket.
type Server struct {
	Version, DataDir string
	Now              func(context.Context, Request) (Result, error)
	Hub              *Hub // nil: no events
	Logf             func(format string, args ...any)

	logMu    sync.Mutex // logReader
	logged   time.Time
	unlogged int
}

// HTTPServer is s with timeouts; Serve it on Listen's listener.
func (s *Server) HTTPServer() *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/now", s.now)
	mux.HandleFunc("GET /v1/events", s.events)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: nowTimeout + 10*time.Second, MaxHeaderBytes: 8 << 10}
	srv.SetKeepAlivesEnabled(false) // one request a connection: acceptRate bounds both
	return srv
}

func (s *Server) now(w http.ResponseWriter, q *http.Request) {
	ctx, cancel := context.WithTimeout(q.Context(), nowTimeout)
	defer cancel()
	v := q.URL.Query()
	req := Request{Files: v.Get("files") == "1", Sockets: v.Get("sockets") == "1"}
	start := time.Now()
	res, err := s.Now(ctx, req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	if res.Refused != "" {
		s.Logf("live: a sample asked for by %s was refused: %s", q.RemoteAddr, res.Refused)
	} else if !res.Shared {
		s.Logf("live: a sample and a flush for %s (%d ms)", q.RemoteAddr, time.Since(start).Milliseconds())
	}
	res.Version, res.DataDir = s.Version, s.DataDir
	if abs, err := filepath.Abs(res.DataDir); err == nil {
		res.DataDir = abs
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(res)
}

func client(path string, timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", path)
		}}}
}

// dialError explains why the socket did not answer option's request.
func dialError(path, option, doing string, err error) error {
	switch {
	case errors.Is(err, os.ErrPermission):
		return fmt.Errorf("%s: permission denied: %s needs root or membership of the clifr group, as reading the recording does", path, option)
	case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Errorf("%s: no clifrd listens there: is the service running (systemctl status clifrd), version 0.7.0 or later, "+
			"and live_socket not off? What is recorded can be read with --at", path)
	}
	return fmt.Errorf("%s: %w", doing, err)
}

// Now asks the clifrd listening at path for a sample.
func Now(path string, req Request) (Result, error) {
	var res Result
	v := url.Values{}
	if req.Files {
		v.Set("files", "1")
	}
	if req.Sockets {
		v.Set("sockets", "1")
	}
	resp, err := client(path, nowTimeout+5*time.Second).Post("http://clifrd/v1/now?"+v.Encode(), "", nil)
	if err != nil {
		return res, dialError(path, "--now", "asking clifrd for a sample", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return res, fmt.Errorf("clifrd's answer: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return res, fmt.Errorf("clifrd: %s", strings.TrimSpace(string(b)))
	}
	if err := json.Unmarshal(b, &res); err != nil {
		return res, fmt.Errorf("clifrd's answer: %w", err)
	}
	return res, nil
}
