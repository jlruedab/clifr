package recorder

import (
	"net"
	"slices"
	"strconv"
	"time"

	"clifr/internal/bpftcp"
	"clifr/internal/live"
	"clifr/internal/store"
)

// While someone follows the events (clifr events --follow), the recorder
// applies them every followEvery, not every tcpDrainEvery. A start waits for
// the program's name (its exec) and an accepted connection for its owner, at
// most followHold: with followEvery on top, a second.
const (
	followEvery = 500 * time.Millisecond
	followHold  = 500 * time.Millisecond
)

// follower publishes what the recorder records, as it is applied. Only the
// recorder's loop uses it (the hub is safe from any goroutine), so what is
// published before a flush is in its files, and what comes after is not.
type follower struct {
	hub    *live.Hub
	out    []live.Event // sent, sorted by time, by followRest
	starts map[procKey]heldStart
	opens  map[int64]heldOpen // by connection id
	// ended are the processes that ended lately, two spells of endedFor: a
	// connection's owner and a signal's sender are often gone by the time
	// their event is applied.
	ended   [2]map[int]endedProc
	endedAt time.Time
	steps   []clockStep // the clock's steps since the start (noteClockStep)
}

// clockStep: the clock moved by d ms, found at ts.
type clockStep struct{ ts, d int64 }

// startMS is a process's start on the clock in force then: keys have it on
// the clock of the recorder's start (as query.startShift).
func (f *follower) startMS(key procKey) int64 {
	var shift int64
	for _, s := range f.steps {
		if s.ts <= key.start+shift+s.d {
			shift += s.d
		}
	}
	return key.start + shift
}

type heldStart struct {
	ev    live.Event
	since time.Time
}

type endedProc struct {
	key   procKey
	attrs store.ProcUpdate
}

const endedFor = 5 * time.Second

type heldOpen struct {
	c     *tconn
	since time.Time
}

func newFollower() follower {
	return follower{hub: live.NewHub(), starts: map[procKey]heldStart{}, opens: map[int64]heldOpen{}}
}

// Hub is where the recorder publishes its events.
func (r *Recorder) Hub() *live.Hub { return r.follow.hub }

func (f *follower) on() bool { return f.hub.Active() }

func (f *follower) startEvent(key procKey, u store.ProcUpdate) live.Event {
	uid := u.UID
	return live.Event{TS: f.startMS(key), Kind: "start", Exact: true, PID: key.pid, PPID: u.PPID, UID: &uid, Comm: u.Comm, Cmdline: u.Cmdline}
}

// started holds the start of a process until execed or followHold.
func (f *follower) started(key procKey, u store.ProcUpdate) {
	if !f.on() {
		return
	}
	if _, ok := f.starts[key]; !ok {
		f.starts[key] = heldStart{f.startEvent(key, u), time.Now()}
	}
}

// execed releases the start of a process that runs its own program now. A
// later exec is not an event.
func (f *follower) execed(key procKey, u store.ProcUpdate) {
	if _, ok := f.starts[key]; ok {
		delete(f.starts, key)
		f.out = append(f.out, f.startEvent(key, u))
	}
}

func (f *follower) release(key procKey) {
	if h, ok := f.starts[key]; ok {
		delete(f.starts, key)
		f.out = append(f.out, h.ev)
	}
}

// followExit: again, a further exit event of the same process (its threads'
// can each give one); the last one's time is recorded.
func (r *Recorder) followExit(key procKey, u store.ProcUpdate, ev procEvent, oom, again bool) {
	f := &r.follow
	if !f.on() {
		return
	}
	f.release(key)
	e := f.startEvent(key, u)
	e.Kind, e.StartMS, e.TS = "exit", e.TS, ev.ts
	e.Code, e.Signal, e.OOM = ev.exitCode, ev.signal, oom
	if k := ev.killer; k != nil {
		e.Killer = &live.Killer{PID: k.PID, UID: k.UID, Comm: k.Comm}
		if k.PID != 0 {
			if o, ok := r.known(k.PID, 0); ok {
				e.Killer.Cmdline = o.Cmdline
			}
		}
	}
	if again {
		for i := len(f.out) - 1; i >= 0; i-- {
			if o := &f.out[i]; o.Kind == "exit" && o.PID == key.pid && o.StartMS == e.StartMS {
				*o = e
				break
			}
		}
		return
	}
	f.out = append(f.out, e)
	if now := time.Now(); now.Sub(f.endedAt) > endedFor {
		f.ended[0], f.ended[1], f.endedAt = map[int]endedProc{}, f.ended[0], now
	}
	f.ended[0][key.pid] = endedProc{key, u}
}

// followVanished: a sampled process is gone and no event said when.
func (r *Recorder) followVanished(e *procEntry) {
	f := &r.follow
	if !f.on() {
		return
	}
	f.release(e.key)
	ev := f.startEvent(e.key, e.upd)
	ev.Kind, ev.StartMS, ev.TS, ev.Exact, ev.OOM = "exit", ev.TS, e.last, false, e.oom
	f.out = append(f.out, ev)
}

func (r *Recorder) followOOM(o store.OOMEvent, key procKey, ev procEvent) {
	f := &r.follow
	if !f.on() {
		return
	}
	u, ok := r.known(o.PID, key.start)
	if !ok {
		u = ev.attrs
	}
	e := live.Event{TS: o.TS, Kind: "oom", Exact: true, PID: o.PID, PPID: u.PPID, Comm: o.Comm, Cmdline: u.Cmdline, RSSKB: o.RSSKB}
	if ok {
		e.UID = &u.UID
	}
	f.out = append(f.out, e)
}

// known is what is recorded of the process pid that started at start (0:
// the last one that had the pid).
func (r *Recorder) known(pid int, start int64) (store.ProcUpdate, bool) {
	is := func(k procKey) bool { return start == 0 || k.start == start }
	if k, ok := r.evByPID[pid]; ok && is(k) {
		if ep := r.evProcs[k]; ep != nil {
			return ep.ev.attrs, true
		}
	}
	if e := r.byPID[pid]; e != nil && is(e.key) {
		return e.upd, true
	}
	for _, m := range r.follow.ended {
		if e, ok := m[pid]; ok && is(e.key) {
			return e.attrs, true
		}
	}
	return store.ProcUpdate{}, false
}

// opened holds a connection seen from its first state change on.
func (f *follower) opened(c *tconn) {
	if c.row.Source == store.SrcEBPF && f.hub.Wants("tcp") {
		f.opens[c.row.ID] = heldOpen{c, time.Now()}
	}
}

// releaseOpen publishes a held connection. One without an address yet stays
// (connect picks its port after its first state change, in an event of its
// own), until it has one or is closed.
func (f *follower) releaseOpen(r *Recorder, id int64) {
	h, ok := f.opens[id]
	if !ok || h.c.row.Family == 0 && h.c.row.CloseTS == 0 {
		return
	}
	delete(f.opens, id)
	if d := h.c.row.Direction; d != store.DirNone && d != store.DirUnknown {
		r.followTCP(h.c, live.TCP{Open: true}, h.c.row.OpenTS)
	}
}

func (r *Recorder) followClosed(c *tconn) {
	if !r.follow.hub.Wants("tcp") {
		return
	}
	r.follow.releaseOpen(r, c.row.ID)
	r.followTCP(c, live.TCP{Closed: true, NeverSetUp: c.row.FinalState == bpftcp.SynSent}, c.row.CloseTS)
}

func (r *Recorder) followTCP(c *tconn, t live.TCP, ts int64) {
	if c.row.Family == 0 {
		return // a connect that failed before it had an address
	}
	fam := int(c.row.Family)
	addr := func(a store.Addr, port uint16) string {
		return net.JoinHostPort(a.String(fam), strconv.Itoa(int(port)))
	}
	t.Dir, t.Local, t.Peer, t.NetNS = c.row.Direction.String(), addr(c.row.LAddr, c.row.LPort), addr(c.row.RAddr, c.row.RPort), c.row.NetNS
	e := live.Event{TS: ts, Kind: "tcp", Exact: true, PID: int(c.row.PID)}
	e.Detail, e.Status = t.Text()
	if t.Closed {
		e.StartMS = c.row.OpenTS
	}
	if e.PID != 0 {
		if u, ok := r.known(e.PID, c.row.StartTime); ok {
			e.PPID, e.UID, e.Comm, e.Cmdline = u.PPID, &u.UID, u.Comm, u.Cmdline
		}
	}
	r.follow.out = append(r.follow.out, e)
}

func (f *follower) add(evs []live.Event) {
	if f.on() {
		f.out = append(f.out, evs...)
	}
}

func (f *follower) mounts(ms []store.MountEvent) {
	for _, m := range ms {
		if m.Action != "present" {
			f.add([]live.Event{{TS: m.TS, Kind: m.Action, Exact: true, Detail: live.MountText(m.Point, m.FSType, m.Source, m.Options)}})
		}
	}
}

// followRest sends what is published, with the starts and connections held
// long enough, and a sample's own rows (b) or, between samples (nil), the
// mounts and units that changed since.
func (r *Recorder) followRest(b *store.Batch) {
	if b == nil && r.follow.on() { // a sample has taken them
		if r.mounts != nil {
			r.follow.mounts(r.mounts.fresh())
		}
		if r.units != nil {
			r.follow.add(r.units.takeEvents())
		}
	}
	r.followSend(b)
}

func (r *Recorder) followSend(b *store.Batch) {
	f := &r.follow
	if !f.on() {
		if !f.endedAt.IsZero() || len(f.starts)+len(f.opens)+len(f.out) > 0 { // the last reader left
			clear(f.starts)
			clear(f.opens)
			f.out, f.ended = nil, [2]map[int]endedProc{}
			f.endedAt = time.Time{}
		}
		return
	}
	now := time.Now()
	for k, h := range f.starts {
		if now.Sub(h.since) >= followHold {
			f.release(k)
		}
	}
	for id, h := range f.opens {
		_, owned := r.known(int(h.c.row.PID), h.c.row.StartTime)
		if now.Sub(h.since) >= followHold || h.c.row.PID != 0 && owned && h.c.row.Family != 0 {
			f.releaseOpen(r, id)
		}
	}
	if b != nil {
		for _, g := range b.Guard {
			f.out = append(f.out, live.Event{TS: g.TS, Kind: "guard", Exact: true, Detail: g.Kind + ": " + g.Detail})
		}
		for _, ts := range b.Skips {
			f.out = append(f.out, live.Event{TS: ts, Kind: "skipped", Exact: true, Detail: live.SkippedText})
		}
	}
	slices.SortStableFunc(f.out, func(a, b live.Event) int { return int(a.TS - b.TS) })
	f.hub.Publish(f.out)
	clear(f.out)
	f.out = f.out[:0]
}

// followFlushed tells the readers that wait for it (events --since T
// --follow) that the files hold what was published. Not among it: the start
// of a process that only its events know and that has not ended (it is
// written at its end, or once a sample sees it).
func (r *Recorder) followFlushed() {
	f := &r.follow
	if !f.on() {
		return
	}
	for id := range f.opens { // in the files already, if they have an address
		f.releaseOpen(r, id)
	}
	// Not followRest: mounts and units that changed while the files were
	// written are not in them, and go after the mark.
	r.followSend(nil)
	var notYet []live.Event
	for key, ep := range r.evProcs {
		if _, held := f.starts[key]; !held && ep.exit == 0 {
			notYet = append(notYet, f.startEvent(key, ep.ev.attrs))
		}
	}
	f.hub.Flushed(time.Now().UnixMilli(), notYet)
}
