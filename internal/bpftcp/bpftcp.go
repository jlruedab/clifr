// Package bpftcp loads the eBPF programs in tcpevents.bpf.c and reads TCP
// connection events: state changes (with the owner, and on close the
// connection's retransmit and reset counts), accepted connections and their
// fds, and the application closing its socket.
//
// Needs the same privileges as internal/bpfproc. It prefers the ring buffer
// and fentry/fexit, and falls back to a perf event array and kprobes.
package bpftcp

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

type Kind uint32

const (
	State         Kind = 1 // a TCP state change
	Accept        Kind = 2 // the owner of an accepted connection
	AcceptFD      Kind = 3 // ... and the fd the accept syscall returned
	AppClose      Kind = 4 // the application closed the socket
	TimeWaitStart Kind = 5 // continues as a time-wait socket in state New (TimeWait or FinWait2)
	ActiveReset   Kind = 6 // sent an RST on abort (after its TCP_CLOSE)
	TimeWaitEnd   Kind = 7 // a time-wait socket went away (addresses in the event)
	LateCount     Kind = 8 // a reset or retransmit of a socket already in TCP_CLOSE (counts in the event)
	LocalPort     Kind = 9 // the local port a connect() got after its SYN_SENT event (SPort)
	// TimeWaitRearm: a time-wait socket's timer restarted (addresses in the
	// event, New = its substate): the peer's FIN came to a FIN_WAIT2 one, now
	// TIME_WAIT, or a FIN came again to a TIME_WAIT one.
	TimeWaitRearm Kind = 10
	// Retrans: a segment retransmitted, or a tail loss probe (TLP), with the
	// socket's state (New), addresses, the current process (Owner.PID, often
	// 0: a timer) and the segment's sequence number (tcpretrans).
	Retrans Kind = 11
)

func (k Kind) String() string {
	if k >= State && k <= Retrans {
		return [...]string{"", "state", "accept", "accept_fd", "app_close", "time_wait", "active_reset", "time_wait_end", "late_count", "local_port", "time_wait_rearm", "retrans"}[k]
	}
	return "unknown"
}

var Kinds = []Kind{State, Accept, AcceptFD, AppClose, TimeWaitStart, ActiveReset, TimeWaitEnd, LateCount, LocalPort, TimeWaitRearm, Retrans}

// TCP states, as the kernel numbers them.
const (
	Established = 1
	SynSent     = 2
	SynRecv     = 3
	FinWait1    = 4
	FinWait2    = 5
	TimeWait    = 6
	Close       = 7
	CloseWait   = 8
	LastAck     = 9
	Listen      = 10
	Closing     = 11
)

type Owner struct {
	PID     int    // 0: unknown
	StartNS uint64 // process start, ns since boot
	FD      int    // -1: unknown
	Inode   uint64 // 0: unknown
}

type Event struct {
	Kind     Kind
	MonoNS   uint64
	SK       uint64 // kernel sock pointer: identifies the connection while it exists
	NetNS    uint32 // the socket's network namespace (inode of /proc/PID/ns/net; 0 unknown)
	IfIndex  int    // the device the socket is bound to, in its namespace (ss's "addr%if"); 0: none
	Old, New int    // State
	Family   int    // 2 or 10
	SAddr    netip.Addr
	DAddr    netip.Addr
	SPort    int
	DPort    int
	Owner    Owner
	V6Only   bool // State to Listen: an IPv6 socket that does not accept IPv4
	// Retrans: a tail loss probe (else a retransmit), and the segment's
	// first sequence number (0 for a TLP).
	TLP bool
	Seq uint32
	// State to Close: the connection's counters.
	Retransmits, ResetsSent, ResetsReceived uint32
	// State to Close: its traffic as tcp_info counts it (HasTraffic).
	Traffic    Traffic
	HasTraffic bool
}

// Traffic is a TCP socket's byte and segment counters, as tcp_info reports
// them: bytes sent and acknowledged (retransmits not counted again), bytes
// received, segments sent (pure ACKs and retransmits included) and received.
type Traffic struct {
	BytesAcked, BytesReceived uint64
	SegsOut, SegsIn           uint32
}

type Options struct {
	ForcePerf    bool // perf event array even if a ring buffer is available
	ForceKprobes bool // kprobes even if fentry/fexit work, and the classic state tracepoint
	BufferBytes  int  // ring buffer size, or perf buffer per CPU (0: default)
	MapEntries   int  // capacity of the per-connection maps (0: default 131072)
	// RetransPerSec: retransmit and TLP events a second sent at most (the
	// rest only counted: RetransShed); 0: none.
	RetransPerSec uint64
}

type Source struct {
	coll    *ebpf.Collection
	links   []link.Link
	rb      *ringbuf.Reader
	rec     ringbuf.Record // reused by ReadBatch
	busy    bool           // ReadBatch: events are frequent, read in batches
	pr      *perf.Reader
	Buffer  string   // "ringbuf" or "perf"
	Probes  string   // "fentry" or "kprobe"
	State   string   // state changes from "tp_btf" or the classic "tracepoint"
	Missing []string // optional hooks that could not be attached
	TWEnd   bool     // time-wait ends are reported (inet_twsk_kill attached)
	TWRearm bool     // time-wait timer restarts are reported (__inet_twsk_schedule attached)
	TLP     bool     // tail loss probes are reported (tcp_send_loss_probe attached)
	lost    atomic.Uint64
}

func Open(o Options) (*Source, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("memlock rlimit: %w", err)
	}
	if _, err := btf.LoadKernelSpec(); errors.Is(err, btf.ErrNotFound) {
		return nil, errors.New("the kernel has no BTF (/sys/kernel/btf/vmlinux)") // every variant would fail with it
	}
	var errs []error
	for _, perfBuf := range []bool{false, true} {
		if !perfBuf && o.ForcePerf {
			continue
		}
		for _, fentry := range []bool{true, false} {
			if fentry && o.ForceKprobes {
				continue
			}
			for _, btfState := range []bool{true, false} {
				if btfState && o.ForceKprobes {
					continue
				}
				s, err := open(perfBuf, fentry, btfState, o)
				if err == nil {
					return s, nil
				}
				errs = append(errs, fmt.Errorf("buffer %s, probes %s, state %s: %w", map[bool]string{false: "ringbuf", true: "perf"}[perfBuf],
					map[bool]string{true: "fentry", false: "kprobe"}[fentry], map[bool]string{true: "tp_btf", false: "tracepoint"}[btfState], err))
			}
		}
	}
	return nil, errors.Join(errs...)
}

func open(perfBuf, fentry, btfState bool, o Options) (s *Source, err error) {
	var spec *ebpf.CollectionSpec
	if perfBuf {
		spec, err = loadTcpPerf()
	} else {
		spec, err = loadTcpRB()
		if err == nil && o.BufferBytes > 0 {
			spec.Maps["events"].MaxEntries = uint32(o.BufferBytes)
		}
	}
	if err != nil {
		return nil, err
	}
	if o.MapEntries > 0 {
		spec.Maps["owners"].MaxEntries = uint32(o.MapEntries)
		spec.Maps["counters"].MaxEntries = uint32(o.MapEntries)
	}
	// fentry/fexit programs and their kprobe equivalents.
	pairs := [][2]string{{"handle_accept_fexit", "handle_accept_kret"}, {"handle_close_fentry", "handle_close_kprobe"},
		{"handle_tw_fentry", "handle_tw_kprobe"}, {"handle_active_reset_fentry", "handle_active_reset_kprobe"}}
	for _, p := range append(pairs, [2]string{"handle_tw_end_fentry", "handle_tw_end_kprobe"}, [2]string{"handle_tw_rearm_fentry", "handle_tw_rearm_kprobe"},
		[2]string{"handle_tlp_fentry", "handle_tlp_kprobe"}) {
		if fentry {
			delete(spec.Programs, p[1])
		} else {
			delete(spec.Programs, p[0])
		}
	}
	if fentry {
		delete(spec.Programs, "handle_connect_kret")
	} else {
		delete(spec.Programs, "handle_connect4_fexit")
		delete(spec.Programs, "handle_connect6_fexit")
	}
	if btfState {
		delete(spec.Programs, "handle_set_state")
	} else {
		delete(spec.Programs, "handle_set_state_btf")
		delete(spec.Programs, "handle_set_state_btf2")
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, err
	}
	s = &Source{coll: coll, Buffer: "ringbuf", Probes: "kprobe", State: "tracepoint"}
	defer func() {
		if err != nil {
			s.Close()
		}
	}()
	rcap := struct{ Sec, N, Limit, Shed uint64 }{Limit: o.RetransPerSec}
	if err = coll.Maps["retrans_cap"].Put(uint32(0), rcap); err != nil {
		return
	}
	tp := func(group, name, prog string, required bool) error {
		l, err := link.Tracepoint(group, name, coll.Programs[prog], nil)
		if err != nil {
			if required {
				return fmt.Errorf("attach %s:%s: %w", group, name, err)
			}
			s.Missing = append(s.Missing, group+":"+name)
			return nil
		}
		s.links = append(s.links, l)
		return nil
	}
	// The state tracepoint is attached last: everything that completes a
	// state change (owners, fds, time-wait, resets) is already in place
	// when the first one is reported.
	for _, t := range [][2]string{{"sys_enter_connect", "handle_enter_connect"}, {"sys_exit_connect", "handle_exit_connect"},
		{"sys_enter_listen", "handle_enter_listen"}, {"sys_exit_listen", "handle_exit_listen"},
		{"sys_exit_accept4", "handle_exit_accept4"}, {"sys_exit_accept", "handle_exit_accept"}} {
		tp("syscalls", t[0], t[1], false) // without them owners have no fd
	}
	for _, t := range [][2]string{{"tcp_retransmit_skb", "handle_retransmit"}, {"tcp_send_reset", "handle_send_reset"},
		{"tcp_receive_reset", "handle_receive_reset"}} {
		tp("tcp", t[0], t[1], false)
	}
	var l link.Link
	if fentry {
		for _, p := range pairs {
			if l, err = link.AttachTracing(link.TracingOptions{Program: coll.Programs[p[0]]}); err != nil {
				return
			}
			s.links = append(s.links, l)
		}
		s.Probes = "fentry"
	} else {
		for _, k := range []struct {
			fn, prog string
			ret      bool
		}{{"inet_csk_accept", "handle_accept_kret", true}, {"tcp_close", "handle_close_kprobe", false},
			{"tcp_time_wait", "handle_tw_kprobe", false}, {"tcp_send_active_reset", "handle_active_reset_kprobe", false}} {
			if k.ret {
				l, err = link.Kretprobe(k.fn, coll.Programs[k.prog], nil)
			} else {
				l, err = link.Kprobe(k.fn, coll.Programs[k.prog], nil)
			}
			if err != nil {
				return
			}
			s.links = append(s.links, l)
		}
	}
	// Optional: the local port of a connect as soon as the kernel picks it
	// (else when the connect syscall returns: late for a blocking connect).
	if fentry {
		for _, p := range [][2]string{{"handle_connect4_fexit", "tcp_v4_connect"}, {"handle_connect6_fexit", "tcp_v6_connect"}} {
			if l, err := link.AttachTracing(link.TracingOptions{Program: coll.Programs[p[0]]}); err == nil {
				s.links = append(s.links, l)
			} else {
				s.Missing = append(s.Missing, p[1])
			}
		}
	} else {
		for _, fn := range []string{"tcp_v4_connect", "tcp_v6_connect"} {
			if l, err := link.Kretprobe(fn, coll.Programs["handle_connect_kret"], nil); err == nil {
				s.links = append(s.links, l)
			} else {
				s.Missing = append(s.Missing, fn)
			}
		}
	}
	// Optional: inet_twsk_kill is static and may be inlined or renamed.
	var twl link.Link
	var twErr error
	if fentry {
		twl, twErr = link.AttachTracing(link.TracingOptions{Program: coll.Programs["handle_tw_end_fentry"]})
	} else {
		twl, twErr = link.Kprobe("inet_twsk_kill", coll.Programs["handle_tw_end_kprobe"], nil)
	}
	if twErr == nil {
		s.links, s.TWEnd = append(s.links, twl), true
	} else {
		s.Missing = append(s.Missing, "inet_twsk_kill")
	}
	// Optional: a FIN_WAIT2 time-wait socket becoming TIME_WAIT is seen only here.
	if fentry {
		twl, twErr = link.AttachTracing(link.TracingOptions{Program: coll.Programs["handle_tw_rearm_fentry"]})
	} else {
		twl, twErr = link.Kprobe("__inet_twsk_schedule", coll.Programs["handle_tw_rearm_kprobe"], nil)
	}
	if twErr == nil {
		s.links, s.TWRearm = append(s.links, twl), true
	} else {
		s.Missing = append(s.Missing, "__inet_twsk_schedule")
	}
	// Optional: tail loss probes (tcpretrans -l).
	if o.RetransPerSec > 0 {
		if fentry {
			twl, twErr = link.AttachTracing(link.TracingOptions{Program: coll.Programs["handle_tlp_fentry"]})
		} else {
			twl, twErr = link.Kprobe("tcp_send_loss_probe", coll.Programs["handle_tlp_kprobe"], nil)
		}
		if twErr == nil {
			s.links, s.TLP = append(s.links, twl), true
		} else {
			s.Missing = append(s.Missing, "tcp_send_loss_probe")
		}
	}
	if btfState {
		// The second program first: it reports what the first one misses.
		for _, p := range []string{"handle_set_state_btf2", "handle_set_state_btf"} {
			if l, err = link.AttachTracing(link.TracingOptions{Program: coll.Programs[p]}); err != nil {
				return
			}
			s.links = append(s.links, l)
		}
		s.State = "tp_btf"
	} else if err = tp("sock", "inet_sock_set_state", "handle_set_state", true); err != nil {
		return
	}
	if perfBuf {
		size := o.BufferBytes
		if size <= 0 {
			size = 512 << 10
		}
		s.pr, err = perf.NewReader(coll.Maps["events"], size)
		s.Buffer = "perf"
	} else {
		s.rb, err = ringbuf.NewReader(coll.Maps["events"])
	}
	return s, err
}

// RetransShed counts the retransmit and TLP events not sent above
// Options.RetransPerSec.
func (s *Source) RetransShed() uint64 {
	var c struct{ Sec, N, Limit, Shed uint64 }
	if s.coll.Maps["retrans_cap"].Lookup(uint32(0), &c) != nil {
		return 0
	}
	return c.Shed
}

func (s *Source) Close() error {
	var errs []error
	for _, l := range s.links {
		errs = append(errs, l.Close())
	}
	if s.rb != nil {
		errs = append(errs, s.rb.Close())
	}
	if s.pr != nil {
		errs = append(errs, s.pr.Close())
	}
	s.coll.Close()
	return errors.Join(errs...)
}

var ErrTimeout = os.ErrDeadlineExceeded

// Read waits up to wait for the next event.
func (s *Source) Read(wait time.Duration) (Event, error) {
	for {
		var raw []byte
		if s.rb != nil {
			s.rb.SetDeadline(time.Now().Add(wait))
			rec, err := s.rb.Read()
			if err != nil {
				return Event{}, err
			}
			raw = rec.RawSample
		} else {
			s.pr.SetDeadline(time.Now().Add(wait))
			rec, err := s.pr.Read()
			if err != nil {
				return Event{}, err
			}
			if rec.LostSamples > 0 {
				s.lost.Add(rec.LostSamples)
				continue
			}
			raw = rec.RawSample
		}
		return decode(raw)
	}
}

// batchMax bounds one ReadBatch, so that the caller's lock is taken regularly.
const batchMax = 4096

// ReadBatch appends the events waiting in the buffer to dst. With none
// waiting it blocks for the next one, up to wait (ErrTimeout after that). If
// that one came within half of pause, events are frequent: from then on each
// call first leaves the buffer alone for pause and takes what has gathered,
// until a pause brings fewer than busyBatch events. Reading in batches
// instead of one wake-up per event is what keeps the reader cheap at high
// event rates (the kernel wakes a ring buffer's reader only when it had caught
// up), and blocking keeps it asleep when there are none. (Perf buffers: one
// event per call, as Read.)
func (s *Source) ReadBatch(dst []Event, wait, pause time.Duration) ([]Event, error) {
	if s.rb == nil {
		e, err := s.Read(wait)
		if err != nil {
			return dst, err
		}
		return append(dst, e), nil
	}
	if s.busy {
		// Events were frequent a moment ago: one wake-up per pause.
		time.Sleep(pause)
	}
	dst, err := s.drain(dst)
	s.busy = s.busy && len(dst) >= busyBatch
	if err != nil || len(dst) > 0 {
		return dst, err
	}
	t0 := time.Now()
	s.rb.SetDeadline(t0.Add(wait))
	if err := s.rb.ReadInto(&s.rec); err != nil {
		return dst, err
	}
	e, err := decode(s.rec.RawSample)
	if err != nil {
		return dst, err
	}
	dst = append(dst, e)
	if time.Since(t0) < pause/2 {
		s.busy = true
	}
	return dst, nil
}

// busyBatch: fewer events than this in one pause end the batching.
const busyBatch = 4

// drain appends what is in the ring buffer now, without blocking.
func (s *Source) drain(dst []Event) ([]Event, error) {
	s.rb.SetDeadline(time.Now()) // already over: take what is there
	for n := 0; n < batchMax; n++ {
		err := s.rb.ReadInto(&s.rec)
		if errors.Is(err, ErrTimeout) {
			break
		}
		if err != nil {
			return dst, err
		}
		e, err := decode(s.rec.RawSample)
		if err != nil {
			return dst, err
		}
		dst = append(dst, e)
	}
	return dst, nil
}

// Counters returns the in-kernel counters of a connection still open.
func (s *Source) Counters(sk uint64) (retransmits, resetsSent, resetsReceived uint32, ok bool) {
	var c tcpRBCounters
	if err := s.coll.Maps["counters"].Lookup(sk, &c); err != nil {
		return 0, 0, 0, false
	}
	return c.Retransmits, c.ResetsSent, c.ResetsReceived, true
}

// NoSocketResets counts resets sent without a socket (e.g. a SYN to a closed port).
func (s *Source) NoSocketResets() uint64 {
	var perCPU []uint64
	var n uint64
	if err := s.coll.Maps["nosock_resets"].Lookup(uint32(0), &perCPU); err == nil {
		for _, v := range perCPU {
			n += v
		}
	}
	return n
}

// Drops returns, per kind, events the kernel side could not send, plus
// (index 0) perf samples lost without a known kind.
func (s *Source) Drops() map[Kind]uint64 {
	out := map[Kind]uint64{0: s.lost.Load()}
	for _, k := range Kinds {
		var perCPU []uint64
		if err := s.coll.Maps["drops"].Lookup(uint32(k), &perCPU); err == nil {
			for _, v := range perCPU {
				out[k] += v
			}
		}
	}
	return out
}

// MissedRuns counts the times the kernel did not run one of the programs
// because a BPF program was already running on the CPU: events or counts
// lost without a trace in Drops (0 before Linux 5.12). State changes the
// first state program missed and the second reported are not lost.
func (s *Source) MissedRuns() (n uint64) {
	for _, p := range s.coll.Programs {
		if st, err := p.Stats(); err == nil {
			n += st.RecursionMisses
		}
	}
	return n - min(n, s.StateRescued())
}

// MissedByProgram is the recursion misses per program (state programs
// before the second one's rescues): which hook loses, for diagnosis.
func (s *Source) MissedByProgram() map[string]uint64 {
	out := map[string]uint64{}
	for name, p := range s.coll.Programs {
		if st, err := p.Stats(); err == nil && st.RecursionMisses > 0 {
			out[name] = st.RecursionMisses
		}
	}
	return out
}

// StateRescued counts the state changes reported by the second state program.
func (s *Source) StateRescued() (n uint64) {
	var perCPU []uint64
	if m := s.coll.Maps["state_busy"]; m != nil && m.Lookup(uint32(1), &perCPU) == nil {
		for _, v := range perCPU {
			n += v
		}
	}
	return n
}

// ProgStats returns, per program, how often it ran and for how long (ns),
// while the kernel collects BPF statistics (clifrd --bpf-stats, or
// sysctl kernel.bpf_stats_enabled); empty otherwise.
func (s *Source) ProgStats() map[string][2]uint64 {
	out := map[string][2]uint64{}
	for name, p := range s.coll.Programs {
		if st, err := p.Stats(); err == nil && st.RunCount > 0 {
			out[name] = [2]uint64{st.RunCount, uint64(st.Runtime)}
		}
	}
	return out
}

const eventSize = int(unsafe.Sizeof(tcpRBTcpEvent{}))

// decode copies the raw event into the generated struct (host layout, the
// same bytes the kernel side wrote): no reflection, nothing allocated.
const (
	flagV6Only  = 1 // FLAG_V6ONLY in tcpevents.bpf.c
	flagTLP     = 2 // FLAG_TLP
	flagTraffic = 4 // FLAG_TRAFFIC
)

func decode(raw []byte) (Event, error) {
	if len(raw) < eventSize {
		return Event{}, fmt.Errorf("short TCP event: %d bytes", len(raw))
	}
	var r tcpRBTcpEvent
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&r)), eventSize), raw)
	e := Event{Kind: Kind(r.Kind), MonoNS: r.MonoNs, SK: r.Sk, NetNS: r.Netns, IfIndex: int(r.BoundDevIf), Old: int(r.Oldstate), New: int(r.Newstate),
		Family: int(r.Family), SPort: int(r.Sport), DPort: int(r.Dport), V6Only: r.Flags&flagV6Only != 0,
		Owner:       Owner{PID: int(r.Owner.Pid), StartNS: r.Owner.StartNs, FD: int(r.Owner.Fd), Inode: r.Owner.Inode},
		Retransmits: r.Counters.Retransmits, ResetsSent: r.Counters.ResetsSent, ResetsReceived: r.Counters.ResetsReceived}
	if e.Kind == Retrans {
		e.TLP, e.Seq = r.Flags&flagTLP != 0, r.Seq
	}
	if e.Kind == State && r.Flags&flagTraffic != 0 {
		e.HasTraffic = true
		e.Traffic = Traffic{BytesAcked: r.Traffic.BytesAcked, BytesReceived: r.Traffic.BytesReceived,
			SegsOut: r.Traffic.SegsOut, SegsIn: r.Traffic.SegsIn}
	}
	if e.Kind == State || e.Kind == TimeWaitEnd || e.Kind == TimeWaitRearm || e.Kind == LocalPort || e.Kind == Retrans {
		if e.Family == 2 {
			e.SAddr = netip.AddrFrom4([4]byte(r.Saddr[:4]))
			e.DAddr = netip.AddrFrom4([4]byte(r.Daddr[:4]))
		} else {
			e.SAddr = netip.AddrFrom16(r.Saddr)
			e.DAddr = netip.AddrFrom16(r.Daddr)
		}
	}
	return e, nil
}
