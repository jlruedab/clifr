package recorder

import (
	"context"
	"errors"
	"time"

	"clifr/internal/live"
)

// nowEvery is the least time between two samples taken on request. A
// request within it gets the last one's answer: each costs a sample and a
// flush, and whoever may read the recording may ask. One that took long (a
// busy host) stands for nowShare times as long, so that asking in a loop
// costs at most 1/nowShare of a CPU, but not for more than nowMax.
const (
	nowEvery = 10 * time.Second
	nowShare = 20
	nowMax   = time.Minute
)

// nowCall is a request waiting for the recorder's loop.
type nowCall struct {
	req live.Request
	ans chan live.Result // room for the answer: the loop never waits for the caller
}

// nowState is the last answer and when what it covers was asked for (unix
// ms). Repeated requests are answered from it without reaching the loop, so
// that no caller can keep the loop from its events; a refusal stands as long.
type nowState struct {
	res                    live.Result
	sample, files, sockets int64
	hold                   time.Duration
}

// holdFor is how long an answer that took d stands.
func holdFor(d time.Duration) time.Duration { return min(max(nowEvery, nowShare*d), nowMax) }

// answer is the state's answer to req at now, if it is recent enough.
func (s *nowState) answer(req live.Request, now time.Time) (live.Result, bool) {
	if s == nil {
		return live.Result{}, false
	}
	recent := func(ms int64) bool {
		age := now.UnixMilli() - ms
		return age >= 0 && age < s.hold.Milliseconds()
	}
	if !recent(s.sample) || s.res.Refused == "" && (req.Files && !recent(s.files) || req.Sockets && !recent(s.sockets)) {
		return live.Result{}, false
	}
	res := s.res
	res.Shared = true
	return res, true
}

var errStopping = errors.New("clifrd is stopping")

// Now has the recorder's loop take a sample and write everything to disk,
// and returns once it is there (clifr --now). Safe from any goroutine.
func (r *Recorder) Now(ctx context.Context, req live.Request) (live.Result, error) {
	select {
	case <-r.stopped:
		return live.Result{}, errStopping
	default:
	}
	if res, ok := r.nowLast.Load().answer(req, time.Now()); ok {
		return res, nil
	}
	c := nowCall{req: req, ans: make(chan live.Result, 1)}
	select {
	case r.nowCh <- c:
	case <-r.stopped:
		return live.Result{}, errStopping
	case <-ctx.Done():
		return live.Result{}, ctx.Err()
	}
	select {
	case a := <-c.ans:
		return a, nil
	case <-r.stopped:
		return live.Result{}, errStopping
	case <-ctx.Done():
		return live.Result{}, ctx.Err()
	}
}

// serveNow answers c and every other request waiting with one sample and
// one flush. walked reports an fd walk (the loop's next one is due an
// interval later). An error is a failed sample, as in the loop.
func (r *Recorder) serveNow(c nowCall) (sampled, walked bool, err error) {
	calls, req := []nowCall{c}, c.req
	for more := true; more; {
		select {
		case c := <-r.nowCh:
			calls = append(calls, c)
			req.Files, req.Sockets = req.Files || c.req.Files, req.Sockets || c.req.Sockets
		default:
			more = false
		}
	}
	answer := func(res live.Result) {
		for _, c := range calls {
			c.ans <- res
		}
	}
	now := time.Now()
	last := r.nowLast.Load()
	if res, ok := last.answer(req, now); ok { // asked while the last one ran
		answer(res)
		return false, false, nil
	}
	if last != nil && last.res.Refused == "" && now.Sub(time.UnixMilli(last.sample)) < last.hold {
		// The second sample within a hold reads everything, so that there
		// is no third.
		req.Files, req.Sockets = true, true
	}
	f, ok := r.db.(interface {
		FlushNow() error
		Flushed() (sample, files int64)
	})
	refuse := func(why string) {
		res := live.Result{Refused: why}
		if ok {
			res.SampleMS, res.FilesMS = f.Flushed()
		}
		r.nowLast.Store(&nowState{res: res, sample: now.UnixMilli(), hold: holdFor(time.Since(now))})
		answer(res)
	}
	switch {
	case !ok:
		refuse("its storage cannot write on request")
		return false, false, nil
	case r.flooding.Load():
		refuse("it is shedding events (more processes or connections than its event budget)")
		return false, false, nil
	case r.storeBusy():
		refuse("it is close to its memory guard")
		return false, false, nil
	}
	if now.UnixMilli() == r.lastTS { // a sample's time is its identity
		time.Sleep(time.Millisecond)
		now = time.Now()
	}
	r.nowReq = req
	err = r.sample(now, req.Files)
	r.nowReq = live.Request{}
	if err != nil {
		return false, false, err // the callers see the stop
	}
	if err := f.FlushNow(); err != nil {
		refuse("it cannot write: " + err.Error())
		return true, req.Files, nil
	}
	r.followFlushed()
	res := live.Result{SampleMS: now.UnixMilli()}
	_, res.FilesMS = f.Flushed()
	res.SocketsMS = r.socketsAt(res.SampleMS)
	st := &nowState{res: res, sample: res.SampleMS, hold: holdFor(time.Since(now))}
	if last != nil {
		st.files, st.sockets = last.files, last.sockets
	}
	if req.Files {
		st.files = res.SampleMS
	}
	if req.Sockets {
		st.sockets = res.SampleMS
	}
	r.nowLast.Store(st)
	answer(res)
	return true, req.Files, nil
}

// socketsAt is when every socket was last read: the last keyframe, or with
// sampled TCP the sample itself.
func (r *Recorder) socketsAt(sample int64) int64 {
	if r.tcp == nil {
		return sample
	}
	return r.tcp.dumpStart
}
