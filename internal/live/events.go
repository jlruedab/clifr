package live

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Event is something that happened, as clifrd sends it to clifr events
// --follow: what the recording will hold about it, after redaction and the
// event budget. clifr prints it like the recorded event.
type Event struct {
	TS    int64  `json:"ts_ms"`
	Kind  string `json:"kind"`
	Exact bool   `json:"exact,omitempty"`
	PID   int    `json:"pid,omitempty"`
	PPID  int    `json:"ppid,omitempty"`
	UID   *int   `json:"uid,omitempty"`
	// StartMS: when the process started (exit) or the connection opened
	// (the close of a tcp event).
	StartMS int64   `json:"start_ms,omitempty"`
	Comm    string  `json:"comm,omitempty"`
	Cmdline string  `json:"cmdline,omitempty"`
	Code    *int    `json:"exit_code,omitempty"`
	Signal  *int    `json:"signal,omitempty"`
	OOM     bool    `json:"oom,omitempty"`
	Killer  *Killer `json:"killer,omitempty"`
	RSSKB   int64   `json:"rss_kb,omitempty"`
	// Detail: the text of the other kinds.
	Detail string `json:"detail,omitempty"`
	Status string `json:"status,omitempty"`
	N      int64  `json:"n,omitempty"` // KindLost: how many
}

// Killer is who sent the signal that ended a process (PID 0: the kernel).
type Killer struct {
	PID     int    `json:"pid"`
	UID     int    `json:"uid"`
	Comm    string `json:"comm,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
}

// The stream's own kinds, besides those of clifr events.
const (
	// KindHello is the first line: Detail is the data directory, Status a
	// remark for the reader.
	KindHello = "hello"
	// KindLost: N events are missing here, this reader was too slow.
	KindLost = "lost"
	// KindFlushed (readers that asked for it): what was sent before is in
	// the recording's files, what follows is not.
	KindFlushed = "flushed"
)

// Kinds are the kinds a reader can ask for: those of clifr events but the
// recorder's gaps, which a running recorder has none of.
var Kinds = []string{"start", "exit", "oom", "mount", "unmount", "remount", "unit", "skipped", "guard", "tcp"}

const (
	maxReaders = 8 // followers at once
	// What waits for one reader: the bytes bound the memory. The recorder
	// publishes half a second's events at once: 10,000 at its event budget's
	// maximum, which a reader that keeps up must not lose.
	readerEvents = 32768
	readerBytes  = 4 << 20
	readerWarmup = 10 * time.Second
	// startSlack: a process's start is known to a clock tick.
	startSlack = 20 // ms
	// writeWait is how long a reader may stop reading (a pager holds clifr
	// --follow at its first screen) before its connection is closed.
	writeWait = time.Hour
)

// Hub hands events to the readers. Publishing never waits: a reader that
// falls behind loses events, and is told how many.
type Hub struct {
	active  atomic.Bool
	noTCP   atomic.Bool
	changed chan struct{}

	mu      sync.Mutex
	readers map[*reader]bool
}

func NewHub() *Hub {
	return &Hub{changed: make(chan struct{}, 1), readers: map[*reader]bool{}}
}

// Active reports whether anybody listens.
func (h *Hub) Active() bool { return h.active.Load() }

// NoTCP: the recorder samples TCP sockets, so there are no tcp events.
func (h *Hub) NoTCP() { h.noTCP.Store(true) }

// Wants reports whether somebody listens for kind.
func (h *Hub) Wants(kind string) bool {
	if !h.Active() {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for r := range h.readers {
		if r.kinds[kind] {
			return true
		}
	}
	return false
}

// Changed gets a value when a reader came.
func (h *Hub) Changed() <-chan struct{} { return h.changed }

type reader struct {
	kinds map[string]bool
	mark  bool // wants one KindFlushed
	since time.Time

	// under Hub.mu
	q     [][]byte
	bytes int
	lost  int64
	wake  chan struct{}
}

var errReaders = fmt.Errorf("%d readers follow the events already: that is the most at once", maxReaders)

func (h *Hub) subscribe(kinds map[string]bool, mark bool) (*reader, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.readers) >= maxReaders {
		return nil, errReaders
	}
	r := &reader{kinds: kinds, mark: mark, since: time.Now(), wake: make(chan struct{}, 1)}
	h.readers[r] = true
	h.active.Store(true)
	select {
	case h.changed <- struct{}{}:
	default:
	}
	return r, nil
}

func (h *Hub) unsubscribe(r *reader) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.readers, r)
	h.active.Store(len(h.readers) > 0)
}

// Publish sends the events to those who listen for them.
func (h *Hub) Publish(evs []Event) {
	if len(evs) == 0 || !h.Active() {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	for i := range evs {
		var line []byte
		for r := range h.readers {
			if !r.kinds[evs[i].Kind] {
				continue
			}
			// What waited in the recorder when the reader came is the past.
			// Only at first, so that a clock set back later hides nothing.
			if evs[i].Exact && now.Sub(r.since) < readerWarmup && evs[i].TS < r.since.UnixMilli()-startSlack {
				continue
			}
			if line == nil {
				line = encode(evs[i])
			}
			r.add(line)
		}
	}
}

// Flushed tells the readers waiting for it that everything published so far
// is in the recording's files, at now. notYet: published before, but not in
// the files; sent to them again.
func (h *Hub) Flushed(now int64, notYet []Event) {
	if !h.Active() {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for r := range h.readers {
		if !r.mark {
			continue
		}
		r.mark = false
		if r.lost > 0 {
			r.q = append(r.q, encode(Event{TS: now, Kind: KindLost, N: r.lost}))
		}
		// Room for what follows: the reader takes the past from the
		// recording.
		r.q, r.bytes, r.lost = append(r.q, encode(Event{TS: now, Kind: KindFlushed})), 0, 0
		for _, e := range notYet {
			if r.kinds[e.Kind] {
				r.add(encode(e))
			}
		}
		r.signal()
	}
}

func encode(e Event) []byte {
	b, _ := json.Marshal(e) // strings and numbers: no error
	return append(b, '\n')
}

// add queues a line; from the first that has no room until the reader takes
// the queue, all are counted as lost, so that the gap is in one place.
func (r *reader) add(line []byte) {
	if r.lost > 0 || len(r.q) >= readerEvents || r.bytes+len(line) > readerBytes {
		r.lost++
	} else {
		r.q = append(r.q, line)
		r.bytes += len(line)
	}
	r.signal()
}

func (r *reader) signal() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (h *Hub) take(r *reader) [][]byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	q := r.q
	if r.lost > 0 {
		q = append(q, encode(Event{TS: time.Now().UnixMilli(), Kind: KindLost, N: r.lost}))
	}
	r.q, r.bytes, r.lost = nil, 0, 0
	return q
}

// events is GET /v1/events: a line of JSON per event until the reader goes.
// kinds: comma separated, all when empty; mark=1: say when a flush has
// written what was sent (KindFlushed).
func (s *Server) events(w http.ResponseWriter, q *http.Request) {
	if s.Hub == nil {
		http.Error(w, "this clifrd sends no events", http.StatusNotFound)
		return
	}
	v := q.URL.Query()
	kinds := map[string]bool{}
	for _, k := range strings.Split(cmp.Or(v.Get("kinds"), strings.Join(Kinds, ",")), ",") {
		if !known(k) {
			http.Error(w, fmt.Sprintf("unknown kind of event %q", k), http.StatusBadRequest)
			return
		}
		kinds[k] = true
	}
	r, err := s.Hub.subscribe(kinds, v.Get("mark") == "1")
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer s.Hub.unsubscribe(r)
	s.logReader(q.RemoteAddr)
	dir := s.DataDir
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	c := http.NewResponseController(w)
	c.SetReadDeadline(time.Time{})
	w.Header().Set("Content-Type", "application/x-ndjson")
	hello := Event{TS: time.Now().UnixMilli(), Kind: KindHello, Detail: dir}
	if kinds["tcp"] && s.Hub.noTCP.Load() {
		hello.Status = NoTCPText
	}
	lines := [][]byte{encode(hello)}
	for {
		c.SetWriteDeadline(time.Now().Add(writeWait))
		for _, l := range lines {
			if _, err := w.Write(l); err != nil {
				return
			}
		}
		if c.Flush() != nil {
			return
		}
		select {
		case <-q.Context().Done():
			return
		case <-r.wake:
		}
		lines = s.Hub.take(r)
	}
}

func known(kind string) bool {
	for _, k := range Kinds {
		if k == kind {
			return true
		}
	}
	return false
}

// logReader logs who follows, at most one line in readerLogEvery: a client
// that reconnects in a loop must not fill the journal.
func (s *Server) logReader(who string) {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	if now := time.Now(); now.Sub(s.logged) >= readerLogEvery {
		more := ""
		if s.unlogged > 0 {
			more = fmt.Sprintf(" (and %d others since the last such line)", s.unlogged)
		}
		s.Logf("live: %s follows the events%s", who, more)
		s.logged, s.unlogged = now, 0
		return
	}
	s.unlogged++
}

const readerLogEvery = 10 * time.Second

// Stream is the events of a running clifrd, as they happen.
type Stream struct {
	DataDir string
	Note    string // a remark of clifrd's, "" for none
	body    io.ReadCloser
	dec     *json.Decoder
}

// Follow asks the clifrd listening at path for its events of these kinds.
// mark: with one KindFlushed, after the next sample on request (Now).
func Follow(ctx context.Context, path string, kinds []string, mark bool) (*Stream, error) {
	v := url.Values{"kinds": {strings.Join(kinds, ",")}}
	if mark {
		v.Set("mark", "1")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "http://clifrd/v1/events?"+v.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := client(path, 0).Do(req)
	if err != nil {
		return nil, dialError(path, "--follow", "following clifrd's events", err)
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return nil, errors.New("the clifrd running here sends no events: --follow needs version 0.7.0 or later (restart it after an update)")
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return nil, fmt.Errorf("clifrd: %s", strings.TrimSpace(string(b)))
	}
	s := &Stream{body: resp.Body, dec: json.NewDecoder(resp.Body)}
	hello, err := s.Next()
	if err != nil || hello.Kind != KindHello {
		s.Close()
		return nil, fmt.Errorf("clifrd's answer is not a stream of events (%v)", err)
	}
	s.DataDir, s.Note = hello.Detail, hello.Status
	return s, nil
}

// Next waits for the next event; an error (io.EOF) means clifrd stopped.
func (s *Stream) Next() (Event, error) {
	var e Event
	err := s.dec.Decode(&e)
	return e, err
}

func (s *Stream) Close() error { return s.body.Close() }

// UnitText is a systemd unit's change as a line: its state now and, when
// known, before. was: "" = a unit not loaded before.
func UnitText(name, now, was string) string {
	switch {
	case was == "":
		return name + ": " + now
	}
	return name + ": " + now + ", was " + was
}

// UnitState is a unit's state as systemctl shows it.
func UnitState(load, active, sub string) string {
	s := active + " (" + sub + ")"
	if load != "loaded" && load != "" {
		s = load + ", " + s
	}
	return s
}

// UnitGone is the state of a unit no longer loaded.
const UnitGone = "gone"

// TCP is a connection for its events' text.
type TCP struct {
	Dir          string // active, passive, listen
	Local, Peer  string // address:port
	NetNS        uint32 // 0: the host's
	NeverSetUp   bool   // closed while connecting
	Open, Closed bool   // which event (one of them)
}

// Text is the event as a line, Status its status column.
func (t TCP) Text() (text, status string) {
	switch {
	case t.Dir == "listen" && t.Closed:
		text = "stop listening " + t.Local
	case t.Dir == "listen":
		text = "listen " + t.Local
	case t.Closed:
		text = "close " + t.Local + " -> " + t.Peer
		if t.NeverSetUp {
			text, status = "connect failed "+t.Local+" -> "+t.Peer, "failed"
		}
	case t.Dir == "passive":
		text = "accept " + t.Local + " <- " + t.Peer
	default:
		text = "connect " + t.Local + " -> " + t.Peer
	}
	if t.NetNS != 0 {
		text += fmt.Sprintf(" (netns %d)", t.NetNS)
	}
	return text, status
}

// MountText is a mount change as a line.
func MountText(point, fstype, source, options string) string {
	return fmt.Sprintf("%s type %s from %s (%s)", point, fstype, source, options)
}

// NoTCPText says why there are no tcp events.
const NoTCPText = "no tcp events: clifrd samples the TCP sockets here (no eBPF, or --tcp sample); ss shows them at a sample"

// SkippedText is the line of a skipped sample.
const SkippedText = "sample skipped (the previous one overran the interval)"

// Listen subscribes to every kind, for the recorder's tests; call the
// function when done.
func (h *Hub) Listen() func() {
	k := map[string]bool{}
	for _, n := range Kinds {
		k[n] = true
	}
	r, err := h.subscribe(k, false)
	if err != nil {
		return func() {}
	}
	return func() { h.unsubscribe(r) }
}
