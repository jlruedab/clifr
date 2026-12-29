package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"clifr/internal/duck"
	"clifr/internal/live"
	"clifr/internal/query"
	"clifr/internal/store"
)

// eventFilter is what events' options select.
type eventFilter struct {
	re       *regexp.Regexp
	kinds    map[string]bool // nil: all but tcp
	bySignal func(query.Event) bool
}

func eventFilterOf(p parsed) (f eventFilter, err error) {
	if len(p.pos) > 0 {
		hint := ""
		if _, ok := p.set["signal"]; ok {
			hint = " (a list of signals goes after an equals sign: --signal=KILL,TERM)"
		}
		return f, fmt.Errorf("events: unexpected argument %q%s", p.pos[0], hint)
	}
	if v, ok := p.set["name"]; ok {
		if f.re, err = regexp.Compile(v); err != nil {
			return f, fmt.Errorf("events: --name: %w", err)
		}
	}
	if v, ok := p.set["type"]; ok {
		f.kinds = map[string]bool{}
		for _, k := range splitList([]string{v}) {
			if !slices.Contains(query.EventKinds, k) {
				return f, fmt.Errorf("events: unknown type %q (%s)", k, strings.Join(query.EventKinds, ","))
			}
			f.kinds[k] = true
		}
	}
	if v, ok := p.set["signal"]; ok {
		if f.bySignal, err = query.SignalFilter(v); err != nil {
			return f, fmt.Errorf("events: --signal: %w", err)
		}
		f.kinds = map[string]bool{"exit": true}
	}
	return f, nil
}

func (f eventFilter) events(db *store.DB, from, to int64) ([]query.Event, error) {
	evs, err := query.Events(db, from, to, f.re, f.kinds)
	if f.bySignal != nil {
		evs = slices.DeleteFunc(evs, func(e query.Event) bool { return !f.bySignal(e) })
	}
	return evs, err
}

// live reports whether a followed event is shown; clifrd selects the kinds.
func (f eventFilter) live(e query.Event) bool {
	switch e.Kind {
	case live.KindLost:
		return true
	case "start", "exit", "oom", "tcp":
		if f.re != nil && !f.re.MatchString(e.Command) {
			return false
		}
	}
	return f.bySignal == nil || f.bySignal(e)
}

// liveKinds are the kinds to ask clifrd for.
func (f eventFilter) liveKinds() []string {
	return slices.DeleteFunc(slices.Clone(live.Kinds), func(k string) bool {
		return f.kinds == nil && k == "tcp" || f.kinds != nil && !f.kinds[k]
	})
}

func eventMeta(e query.Event) rowMeta {
	if !e.Exact {
		return rowMeta{Sampled: []string{"ts_ms"}}
	}
	return rowMeta{}
}

// checkFollow refuses events --follow with what it cannot go with.
func checkFollow(g *globals) error {
	switch {
	case g.now, len(g.ats) > 0, g.until != "":
		return usageError{errors.New("events --follow shows what happens from now on: give it no time, or --since for the past before it")}
	case g.host != "":
		return usageError{errors.New("events --follow asks the clifrd of this machine: run it on the host itself (ssh HOST clifr events --follow)")}
	case g.fromBundle:
		return usageError{errors.New("events --follow asks the running clifrd: a bundle has no now")}
	case g.summary, g.changes, g.samples, g.list, g.every != "", g.number != 0, g.interactive:
		return usageError{errors.New("events --follow: --summary, --changes, --samples, --list, --every, --number and --interactive do not apply")}
	}
	return nil
}

// followEvents is events --follow: the running clifrd's events as they
// happen, after those of the recording since --since.
func followEvents(g *globals, p parsed) error {
	f, err := eventFilterOf(p)
	if err != nil {
		return usageError{err}
	}
	if err := checkFollow(g); err != nil {
		return err
	}
	kinds := f.liveKinds()
	if len(kinds) == 0 {
		return usageError{errors.New("events --follow: a running recorder has no gaps to report; without --follow, --type gap lists the recording's")}
	}
	since := g.since
	g.since = ""
	if _, err := resolve(g, false); err != nil { // --tz
		return err
	}
	var from int64
	if since != "" {
		t, err := query.ParseWhen(since, time.Now())
		if err != nil {
			return usageError{fmt.Errorf("--since: %v", err)}
		}
		if from = t.UnixMilli(); !t.Before(time.Now()) {
			return usageError{fmt.Errorf("--since (%s) is not in the past", query.FormatMS(from))}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s, err := live.Follow(ctx, liveSocket(), kinds, from != 0)
	if err != nil {
		return err
	}
	defer s.Close()
	if !sameDir(s.DataDir, g.dataDir) {
		return usageError{fmt.Errorf("--follow: the clifrd running here records to %s, not %s (--data-dir)", s.DataDir, g.dataDir)}
	}
	if s.Note != "" {
		query.Header("%s", s.Note)
	}
	in := pump(ctx, s)
	out := followOut{f: f, json: g.json}
	if f.kinds == nil || f.kinds["exit"] {
		out.by = followSentBy
	}
	zone := query.ZoneLabel(time.Now())
	if from == 0 {
		query.Header("time: from now, %s %s, as it happens", query.FormatMS(time.Now().UnixMilli()), zone)
		out.header()
	} else {
		past, err := followPast(g, f, from, in)
		if err != nil {
			return err
		}
		query.Header("time: %s .. now, %s %s, then as it happens", query.FormatMS(from), query.FormatMS(past.to), zone)
		for _, n := range past.notes {
			query.Header("%s", n)
		}
		out.header()
		out.print(past.evs)
		out.known(past)
	}
	return out.run(in)
}

// followSentBy is the width of SENT BY: a live table cannot wait for its
// widest value.
const followSentBy = 20

// followed is what the stream gave: an event, or how it ended.
type followed struct {
	ev  live.Event
	err error
}

// pump reads the stream into a buffer of its own, so that clifrd does not
// count events as lost while the recording is read. A reader of clifr's that
// stops for good (a pager) is still held to pumpEvents, then to clifrd's
// buffer.
func pump(ctx context.Context, s *live.Stream) <-chan followed {
	ch := make(chan followed, pumpEvents)
	go func() {
		for {
			e, err := s.Next()
			select {
			case ch <- followed{e, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	return ch
}

const pumpEvents = 100_000

// followedPast is the recording's part of --since T --follow.
type followedPast struct {
	evs   []query.Event
	to    int64 // the recording holds what was sent before (clifrd's mark), or up to its last sample
	early []live.Event
	notes []string
}

// followPast has clifrd write what it has to disk and reads the events since
// from. The stream says which of its events came before that: they are in the
// recording, the ones after it are not.
func followPast(g *globals, f eventFilter, from int64, in <-chan followed) (p followedPast, err error) {
	deadline := time.Now().Add(followJoin)
	told := false
	for p.to == 0 {
		res, err := live.Now(liveSocket(), live.Request{})
		if err != nil {
			return p, fmt.Errorf("--follow: %w", err)
		}
		if res.Refused != "" || time.Now().After(deadline) {
			why := res.Refused
			if why == "" {
				why = "no new sample in time"
			}
			if res.SampleMS == 0 {
				return p, fmt.Errorf("--follow: clifrd refused a sample (%s) and has written none since it started: leave out --since", why)
			}
			p.to = res.SampleMS
			p.notes = append(p.notes, fmt.Sprintf("incomplete: clifrd wrote nothing on request (%s): what happened between %s and the start of the live events is not shown here; the recording has it later",
				why, query.FormatMS(res.SampleMS)))
			break
		}
		wait := time.Second
		if !res.Shared {
			wait = 10 * time.Second // the mark is on its way
		} else if !told {
			told = true
			query.Header("waiting for clifrd's next sample on request (one every 10 s, fewer when they are slow)")
		}
		if err := p.await(in, wait); err != nil {
			return p, err
		}
	}
	if p.to <= from {
		return p, usageError{fmt.Errorf("--since (%s) is not before the last sample (%s)", query.FormatMS(from), query.FormatMS(p.to))}
	}
	db, err := openWindow(g, duck.Window{From: from, To: p.to})
	if err != nil {
		return p, err
	}
	defer db.Close()
	if _, err := query.LoadUsers(db, p.to); err != nil {
		return p, err
	}
	w := query.Window{From: from, To: p.to}
	query.RecordingHeaders(db, w, false)
	for _, n := range []string{query.LossNote(db, from, p.to), query.BudgetNote(db, from, p.to, "processes")} {
		if n != "" {
			p.notes = append(p.notes, n)
		}
	}
	if f.kinds["tcp"] {
		if n := query.BudgetNote(db, from, p.to, "tcp"); n != "" {
			p.notes = append(p.notes, n)
		}
	}
	p.evs, err = f.events(db, from, p.to)
	return p, err
}

// followJoin: the longest time clifrd lets an answer stand, and a sample.
const followJoin = 90 * time.Second

// await reads the stream for d or up to the mark, keeping what follows it
// (without a mark: everything).
func (p *followedPast) await(in <-chan followed, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			return nil
		case e := <-in:
			switch {
			case e.err != nil:
				return streamEnd(e.err)
			case e.ev.Kind == live.KindFlushed:
				p.to, p.early = e.ev.TS, nil
				return nil
			}
			p.early = append(p.early, e.ev)
		}
	}
}

func streamEnd(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return errors.New("clifrd stopped: no more events (what it recorded can be read as always)")
	}
	return fmt.Errorf("following clifrd's events: %w", err)
}

// followOut prints events as they come.
type followOut struct {
	f     eventFilter
	json  bool
	by    int
	early []live.Event
	// seen are the last events of the recording's part, up to seenTo: one
	// clifrd sends after the mark may be among them already (the start of a
	// process that waited for its exec, a flush while clifr read the files).
	seen   map[string]bool
	seenTo int64
}

func eventKey(e query.Event) string {
	k := fmt.Sprint(e.TS, " ", e.Kind, " ", e.PID)
	switch e.Kind {
	case "start", "exit", "oom": // their text can differ (the exec came later)
		return k
	}
	return k + " " + e.Detail
}

func (o *followOut) known(p followedPast) {
	o.early, o.seenTo, o.seen = p.early, p.to, map[string]bool{}
	for _, e := range p.evs {
		if e.TS >= p.to-60_000 {
			o.seen[eventKey(e)] = true
		}
	}
}

func (o *followOut) header() {
	if o.json {
		return
	}
	w, done := stdout()
	fmt.Fprintln(w, query.EventsHeader(o.by))
	done()
}

func (o *followOut) print(evs []query.Event) error {
	if len(evs) == 0 {
		return nil
	}
	if o.json {
		return writeLines(evs, func(i int) rowMeta { return eventMeta(evs[i]) })
	}
	w, done := stdout()
	b := bufio.NewWriter(w)
	query.PrintEventLines(b, evs, o.by)
	err := b.Flush()
	done()
	return err
}

// run prints the stream until it ends: what has arrived together at once.
func (o *followOut) run(in <-chan followed) error {
	var evs []query.Event
	take := func(l live.Event) {
		if l.Kind == live.KindFlushed || l.Kind == live.KindHello {
			return
		}
		e := query.LiveEvent(l)
		if e.TS <= o.seenTo && o.seen[eventKey(e)] || !o.f.live(e) {
			return
		}
		evs = append(evs, e)
	}
	for _, l := range o.early {
		take(l)
	}
	o.early = nil
	for {
		if err := o.print(evs); err != nil {
			return err
		}
		evs = evs[:0]
		e := <-in
		for more := true; more && e.err == nil; {
			take(e.ev)
			if len(evs) >= 1000 {
				break
			}
			select {
			case e = <-in:
			default:
				more = false
			}
		}
		if e.err != nil {
			if err := o.print(evs); err != nil {
				return err
			}
			return streamEnd(e.err)
		}
	}
}
