package live

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func serveHub(t *testing.T) (*Hub, string, func()) {
	t.Helper()
	path := filepath.Join(t.TempDir(), SocketName)
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHub()
	srv := (&Server{DataDir: "/data", Hub: h, Logf: t.Logf}).HTTPServer()
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return h, path, func() { srv.Close() }
}

func ev(kind string, pid int) Event {
	return Event{TS: time.Now().UnixMilli(), Kind: kind, Exact: true, PID: pid}
}

func TestFollow(t *testing.T) {
	h, path, stop := serveHub(t)
	if h.Active() {
		t.Error("active without a reader")
	}
	s, err := Follow(context.Background(), path, []string{"start", "exit"}, true)
	if err != nil || s.DataDir != "/data" {
		t.Fatalf("%+v %v", s, err)
	}
	if !h.Active() || !h.Wants("exit") || h.Wants("tcp") {
		t.Error("the hub does not know what the reader wants")
	}
	old := ev("start", 1)
	old.TS -= 5000 // waited in the recorder since before the reader came
	h.Publish([]Event{old, ev("start", 2), ev("tcp", 3), ev("exit", 4)})
	h.Flushed(77, []Event{ev("start", 5), ev("tcp", 5)})
	h.Flushed(78, nil) // the reader asked for one
	h.Publish([]Event{ev("exit", 6)})
	var got []string
	for range 5 {
		e, err := s.Next()
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, fmt.Sprint(e.Kind, " ", e.PID))
	}
	if want := "[start 2 exit 4 flushed 0 start 5 exit 6]"; fmt.Sprint(got) != want {
		t.Errorf("got %v, want %s", got, want)
	}
	stop()
	if _, err := s.Next(); err == nil {
		t.Error("no error after clifrd stopped")
	}
}

// Events arrive long after the request's own time limits.
func TestFollowQuiet(t *testing.T) {
	t.Parallel()
	h, path, _ := serveHub(t)
	s, err := Follow(context.Background(), path, Kinds, false)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(6 * time.Second) // above ReadTimeout
	h.Publish([]Event{ev("start", 9)})
	if e, err := s.Next(); err != nil || e.PID != 9 {
		t.Fatalf("%+v %v", e, err)
	}
}

// A reader that does not read costs a bounded buffer and learns how much it
// missed; the publisher and the other readers go on.
func TestFollowSlow(t *testing.T) {
	h, path, _ := serveHub(t)
	slow, err := Follow(context.Background(), path, Kinds, false)
	if err != nil {
		t.Fatal(err)
	}
	const n = 60_000
	big := strings.Repeat("x", 1000)
	start := time.Now()
	for i := range n {
		e := ev("start", i+1)
		e.Cmdline = big
		h.Publish([]Event{e})
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("publishing took %s", d)
	}
	h.mu.Lock()
	for r := range h.readers {
		if len(r.q) > readerEvents || r.bytes > readerBytes {
			t.Errorf("%d events, %d bytes wait for a reader", len(r.q), r.bytes)
		}
	}
	h.mu.Unlock()
	go func() { // so that a last event always comes
		for range 100 {
			h.Publish([]Event{ev("exit", 1)})
			time.Sleep(20 * time.Millisecond)
		}
	}()
	seen, lost, last := int64(0), int64(0), 0
	for {
		e, err := slow.Next()
		if err != nil {
			t.Fatal(err)
		}
		if e.Kind == "exit" {
			break
		}
		if e.Kind == KindLost {
			lost += e.N
			continue
		}
		if e.PID <= last {
			t.Fatalf("pid %d after %d", e.PID, last)
		}
		seen, last = seen+1, e.PID
	}
	// (exits published while full are lost too)
	if lost == 0 || seen+lost < n || seen+lost > n+100 {
		t.Errorf("%d seen, %d lost of %d", seen, lost, n)
	}
}

func TestFollowNoTCP(t *testing.T) {
	h, path, _ := serveHub(t)
	h.NoTCP()
	for kinds, want := range map[string]string{"tcp": NoTCPText, "start": ""} {
		if s, err := Follow(context.Background(), path, []string{kinds}, false); err != nil || s.Note != want {
			t.Errorf("%s: %+v %v", kinds, s, err)
		}
	}
}

func TestFollowRefused(t *testing.T) {
	h, path, _ := serveHub(t)
	if _, err := Follow(context.Background(), path, []string{"gap"}, false); err == nil || !strings.Contains(err.Error(), `unknown kind of event "gap"`) {
		t.Errorf("%v", err)
	}
	var ss []*Stream
	for range maxReaders {
		s, err := Follow(context.Background(), path, Kinds, false)
		if err != nil {
			t.Fatal(err)
		}
		ss = append(ss, s)
	}
	if _, err := Follow(context.Background(), path, Kinds, false); err == nil || !strings.Contains(err.Error(), "8 readers") {
		t.Errorf("a ninth reader: %v", err)
	}
	for _, s := range ss {
		s.Close()
	}
	for range 100 { // the server notices without having anything to send
		if !h.Active() {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if h.Active() {
		t.Error("still active after every reader left")
	}
	// An older clifrd has no such page.
	old := filepath.Join(t.TempDir(), "old")
	l, err := net.Listen("unix", old)
	if err != nil {
		t.Fatal(err)
	}
	srv := (&Server{Logf: t.Logf}).HTTPServer()
	go srv.Serve(l)
	defer srv.Close()
	if _, err := Follow(context.Background(), old, Kinds, false); err == nil || !strings.Contains(err.Error(), "0.7.0") {
		t.Errorf("no events: %v", err)
	}
	if errors.Is(err, io.EOF) {
		t.Error("EOF")
	}
}

func TestTCPText(t *testing.T) {
	for _, c := range []struct {
		t            TCP
		text, status string
	}{
		{TCP{Dir: "active", Local: "a:1", Peer: "b:2", Open: true}, "connect a:1 -> b:2", ""},
		{TCP{Dir: "passive", Local: "a:1", Peer: "b:2", Open: true, NetNS: 7}, "accept a:1 <- b:2 (netns 7)", ""},
		{TCP{Dir: "listen", Local: "a:1", Open: true}, "listen a:1", ""},
		{TCP{Dir: "listen", Local: "a:1", Closed: true}, "stop listening a:1", ""},
		{TCP{Dir: "active", Local: "a:1", Peer: "b:2", Closed: true}, "close a:1 -> b:2", ""},
		{TCP{Dir: "active", Local: "a:1", Peer: "b:2", Closed: true, NeverSetUp: true}, "connect failed a:1 -> b:2", "failed"},
	} {
		if text, status := c.t.Text(); text != c.text || status != c.status {
			t.Errorf("%+v: %q %q", c.t, text, status)
		}
	}
}
