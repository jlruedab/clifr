// Package bpfproc loads the eBPF programs in procevents.bpf.c and reads
// process fork, exec and exit events and OOM kills from them.
//
// It needs CAP_BPF and CAP_PERFMON (or CAP_SYS_ADMIN on kernels before 5.8)
// and a kernel with BTF (/sys/kernel/btf/vmlinux) for CO-RE. It prefers the
// BPF ring buffer and a BTF tracepoint for fork, and falls back to a perf
// event array and the classic fork tracepoint.
package bpfproc

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"clifr/internal/procfs"
)

type Kind uint32

const (
	Fork Kind = 1
	Exec Kind = 2
	Exit Kind = 3
	OOM  Kind = 4
	// ExecFail: an execve or execveat that returned an error (Ret), with
	// the file name and arguments it was given (execsnoop -x).
	ExecFail Kind = 5
)

func (k Kind) String() string {
	if k >= Fork && k <= ExecFail {
		return [...]string{"", "fork", "exec", "exit", "oom", "exec_fail"}[k]
	}
	return "unknown"
}

// Kinds lists the event kinds, for per-kind counters.
var Kinds = []Kind{Fork, Exec, Exit, OOM, ExecFail}

// ArgsMax is how many bytes of the command line an exec event carries.
const ArgsMax = 1023

type Event struct {
	Kind      Kind
	PID, PPID int // fork: PID is the child
	UID       int
	MonoNS    uint64 // CLOCK_MONOTONIC
	StartNS   uint64 // process start, ns since boot (0: unknown)
	Comm      string
	// Exec and ExecFail.
	CPU           int // the CPU it ran on
	Ret           int // ExecFail: the error (-errno)
	Filename      string
	Cmdline       string // arguments joined by spaces, like /proc/<pid>/cmdline
	Argv0Len      int    // length of argv[0] in Cmdline
	ArgsTruncated bool   // the command line was longer than ArgsMax
	ArgsLen       int    // the whole argument area's length
	// ArgsExact: the arguments separated by NULs (the last one's NUL left
	// out), set only when Cmdline cannot be split back into them at spaces:
	// an argument holds a space or is empty (execsnoop -q). Empty otherwise,
	// and when the command line was truncated.
	ArgsExact string
	// Exit only: the raw wait status (see ExitStatus).
	Status int32
	// OOM only: victim RSS from the tracepoint (0 on kernels that lack it).
	RSSKB uint64
	// Fork (tp_btf), exec and exit, if HaveTTY: controlling terminal (as
	// tty_nr in /proc/<pid>/stat), session and process group. Not set by the
	// classic fork tracepoint, OOM events and kernels before 4.19.
	HaveTTY        bool
	TTY, SID, PGRP int
	// Exit by a signal, when its sender is known (Source.Killers): the
	// process that sent it, or the kernel (KillerKernel: a fault, a timer,
	// the terminal, the OOM killer; no process then).
	HaveKiller   bool
	KillerKernel bool
	KillerPID    int
	KillerUID    int
	KillerComm   string
}

// ExitStatus decodes Status: the exit code, or the signal that killed it.
func (e Event) ExitStatus() (code, signal int) {
	if sig := int(e.Status & 0x7f); sig != 0 {
		return 0, sig
	}
	return int(e.Status>>8) & 0xff, 0
}

// StartTicks is the start time in clock ticks since boot, as in
// /proc/<pid>/stat (the kernel's nsec_to_clock_t).
func (e Event) StartTicks() uint64 {
	return e.StartNS / uint64(1e9/procfs.ClockTicks)
}

type Options struct {
	ForcePerf        bool // use the perf event array even if a ring buffer is available
	ForceClassicFork bool // use the classic fork, exec and exit tracepoints even if tp_btf works (and syscall tracepoints for failed execs)
	BufferBytes      int  // ring buffer size, or perf buffer size per CPU (0: default)
}

type Source struct {
	coll   *ebpf.Collection
	links  []link.Link
	rb     *ringbuf.Reader
	rec    ringbuf.Record // reused by Read
	pr     *perf.Reader
	Buffer string // "ringbuf" or "perf"
	Fork   string // fork, exec and exit from "tp_btf" or classic "tracepoint"
	OOM    bool   // the oom:mark_victim tracepoint is attached
	// Killers: signal_generate is attached, so exits by a signal carry the
	// signal's sender (tp_btf only).
	Killers bool
	// ExecFails: the execve/execveat syscall tracepoints are attached, so
	// failed execs are reported (ExecFail events).
	ExecFails    bool
	ExecFailMode string // "fexit" or "tracepoint"
	lost         atomic.Uint64
}

// Open loads and attaches the programs, trying the preferred features first.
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
		for _, btfFork := range []bool{true, false} {
			if btfFork && o.ForceClassicFork {
				continue
			}
			s, err := open(perfBuf, btfFork, o)
			if err == nil {
				return s, nil
			}
			errs = append(errs, fmt.Errorf("buffer %s, fork %s: %w", map[bool]string{false: "ringbuf", true: "perf"}[perfBuf],
				map[bool]string{true: "tp_btf", false: "tracepoint"}[btfFork], err))
		}
	}
	return nil, errors.Join(errs...)
}

func open(perfBuf, btfFork bool, o Options) (s *Source, err error) {
	var spec *ebpf.CollectionSpec
	if perfBuf {
		spec, err = loadProcPerf()
	} else {
		spec, err = loadProcRB()
		if o.BufferBytes > 0 {
			spec.Maps["events"].MaxEntries = uint32(o.BufferBytes)
		}
	}
	if err != nil {
		return nil, err
	}
	btfProgs := []string{"handle_exec_btf2", "handle_exec_btf", "handle_exit_btf2", "handle_exit_btf", "handle_fork_btf"}
	if !btfFork {
		delete(spec.Programs, "handle_kill_btf")
	}
	if btfFork {
		for _, p := range []string{"handle_fork_tp", "handle_exec", "handle_exit"} {
			delete(spec.Programs, p)
		}
	} else {
		for _, p := range btfProgs {
			delete(spec.Programs, p)
		}
	}
	// The failed-exec programs are optional: fexit, else the syscall
	// tracepoints, else none.
	var coll *ebpf.Collection
	var failMode string
	for _, mode := range []string{"fexit", "tracepoint", ""} {
		if mode == "fexit" && (syscallPrefix() == "" || o.ForceClassicFork) || mode == "tracepoint" && enterReadsStrings() {
			continue
		}
		sp := spec.Copy()
		for _, p := range execFailFexit {
			if mode == "fexit" {
				sp.Programs[p].AttachTo = syscallPrefix() + "sys_" + strings.TrimSuffix(strings.TrimPrefix(p, "handle_"), "_fexit")
			} else {
				delete(sp.Programs, p)
			}
		}
		if mode != "tracepoint" {
			for _, p := range execFailTP {
				delete(sp.Programs, p)
			}
		}
		if coll, err = ebpf.NewCollection(sp); err == nil {
			failMode = mode
			break
		}
	}
	if err != nil {
		return nil, err
	}
	s = &Source{coll: coll, Buffer: "ringbuf", Fork: "tracepoint"}
	defer func() {
		if err != nil {
			s.Close()
		}
	}()
	attach := func(group, name, prog string) error {
		l, err := link.Tracepoint(group, name, coll.Programs[prog], nil)
		if err != nil {
			return fmt.Errorf("attach %s:%s: %w", group, name, err)
		}
		s.links = append(s.links, l)
		return nil
	}
	if btfFork {
		// The second exec and exit programs first: they report what the
		// first ones miss.
		for _, p := range btfProgs {
			var l link.Link
			if l, err = link.AttachTracing(link.TracingOptions{Program: coll.Programs[p]}); err != nil {
				return
			}
			s.links = append(s.links, l)
		}
		s.Fork = "tp_btf"
	} else {
		for _, t := range [][2]string{{"sched_process_exec", "handle_exec"}, {"sched_process_exit", "handle_exit"},
			{"sched_process_fork", "handle_fork_tp"}} {
			if err = attach("sched", t[0], t[1]); err != nil {
				return
			}
		}
	}
	s.OOM = attach("oom", "mark_victim", "handle_oom") == nil // optional
	s.ExecFails = attachExecFails(s, coll, failMode)
	if btfFork {
		// The sender of a fatal signal, and the OOM victim's RSS where the
		// OOM tracepoint lacks it (before 6.x). Optional.
		if l, err := link.AttachTracing(link.TracingOptions{Program: coll.Programs["handle_kill_btf"]}); err == nil {
			s.links = append(s.links, l)
			s.Killers = true
		}
	}
	if perfBuf {
		size := o.BufferBytes
		if size <= 0 {
			size = 256 << 10
		}
		s.pr, err = perf.NewReader(coll.Maps["events"], size)
		s.Buffer = "perf"
	} else {
		s.rb, err = ringbuf.NewReader(coll.Maps["events"])
	}
	return s, err
}

// The failed-exec programs: fexit on the syscall wrappers, or the syscalls
// tracepoints (named after them).
var (
	execFailFexit = []string{"handle_execve_fexit", "handle_execveat_fexit"}
	execFailTP    = []string{"handle_enter_execve", "handle_enter_execveat", "handle_exit_execve", "handle_exit_execveat"}
)

// enterReadsStrings: the kernel's syscall entry tracepoints read their
// string arguments (a __filename_val field; Linux 6.19 or so), and then run
// no BPF program for execve: the tracepoint mode of the failed-exec
// programs would attach and never report.
func enterReadsStrings() bool {
	for _, dir := range []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"} {
		if b, err := os.ReadFile(dir + "/events/syscalls/sys_enter_execve/format"); err == nil {
			return bytes.Contains(b, []byte("__filename_val"))
		}
	}
	return false
}

// ExecFailTracepointsWork: the syscall tracepoint mode of the failed-exec
// programs works on this kernel (see enterReadsStrings).
func ExecFailTracepointsWork() bool { return !enterReadsStrings() }

// syscallPrefix is the prefix of the syscall wrappers' names on this
// architecture ("" if unknown: no fexit then).
func syscallPrefix() string {
	switch runtime.GOARCH {
	case "amd64":
		return "__x64_"
	case "arm64":
		return "__arm64_"
	}
	return ""
}

// attachExecFails attaches the failed-exec programs loaded (mode "fexit" or
// "tracepoint"), all or none (an entry without its exit would only fill the
// map).
func attachExecFails(s *Source, coll *ebpf.Collection, mode string) bool {
	var ls []link.Link
	progs := execFailFexit
	if mode == "tracepoint" {
		progs = execFailTP
	}
	ok := mode != ""
	for _, p := range progs {
		if !ok {
			break
		}
		var l link.Link
		var err error
		if mode == "fexit" {
			l, err = link.AttachTracing(link.TracingOptions{Program: coll.Programs[p]})
		} else {
			l, err = link.Tracepoint("syscalls", "sys_"+strings.TrimPrefix(p, "handle_"), coll.Programs[p], nil)
		}
		if ok = err == nil; ok {
			ls = append(ls, l)
		}
	}
	if !ok {
		for _, l := range ls {
			l.Close()
		}
		return false
	}
	s.links = append(s.links, ls...)
	s.ExecFailMode = mode
	return true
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

// ErrTimeout is returned by Read when no event arrived within the wait.
var ErrTimeout = os.ErrDeadlineExceeded

// Read waits up to wait for the next event.
func (s *Source) Read(wait time.Duration) (Event, error) {
	for {
		var raw []byte
		if s.rb != nil {
			s.rb.SetDeadline(time.Now().Add(wait))
			if err := s.rb.ReadInto(&s.rec); err != nil {
				return Event{}, err
			}
			raw = s.rec.RawSample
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

// ErrFlushed is returned by ReadBatch once it has returned every event
// that was waiting when Flush was called.
var ErrFlushed = ringbuf.ErrFlushed // the same error as perf.ErrFlushed

// Flush makes the reader return what is waiting now, then ErrFlushed.
func (s *Source) Flush() error {
	if s.rb != nil {
		return s.rb.Flush()
	}
	return s.pr.Flush()
}

// batchMax bounds one ReadBatch.
const batchMax = 4096

// ReadBatch appends to dst the events that are waiting. With none waiting
// it blocks until the kernel wakes it (an event that must be handled at
// once, or a filling buffer: see OUTPUT in procevents.bpf.c), until wait,
// or until Flush. Events sent without a wake-up are taken at the next call.
// It returns ErrTimeout if nothing came and ErrFlushed (with the events
// before it) after a Flush.
func (s *Source) ReadBatch(dst []Event, wait time.Duration) ([]Event, error) {
	if s.rb == nil {
		e, err := s.Read(wait)
		if err != nil {
			return dst, err
		}
		return append(dst, e), nil
	}
	s.rb.SetDeadline(time.Now().Add(wait))
	n := len(dst)
	for len(dst)-n < batchMax {
		err := s.rb.ReadInto(&s.rec)
		if errors.Is(err, ErrTimeout) && len(dst) > n {
			return dst, nil
		}
		if err != nil {
			return dst, err
		}
		e, err := decode(s.rec.RawSample)
		if err != nil {
			return dst, err
		}
		dst = append(dst, e)
		if len(dst) == n+1 {
			s.rb.SetDeadline(time.Now()) // woken: take the rest without waiting
		}
	}
	return dst, nil
}

// Drops returns, per kind, the events the kernel side could not send, plus
// (index 0) perf samples lost without a known kind.
func (s *Source) Drops() map[Kind]uint64 {
	out := map[Kind]uint64{0: s.lost.Load()}
	m := s.coll.Maps["drops"]
	for _, k := range Kinds {
		var perCPU []uint64
		if err := m.Lookup(uint32(k), &perCPU); err == nil {
			for _, v := range perCPU {
				out[k] += v
			}
		}
	}
	return out
}

// MissedRuns counts the times the kernel did not run one of the programs
// because another BPF program was running on the CPU: events lost without a
// trace in Drops (0 before Linux 5.12). Execs and exits the first program
// missed and the second reported are not lost.
func (s *Source) MissedRuns() (n uint64) {
	for _, p := range s.coll.Programs {
		if st, err := p.Stats(); err == nil {
			n += st.RecursionMisses
		}
	}
	var rescued uint64
	if m := s.coll.Maps["busy"]; m != nil {
		for _, k := range []uint32{2, 3} { // RESCUED_EXEC, RESCUED_EXIT
			var perCPU []uint64
			if m.Lookup(k, &perCPU) == nil {
				for _, v := range perCPU {
					rescued += v
				}
			}
		}
	}
	return n - min(n, rescued)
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

const eventSize = int(unsafe.Sizeof(procRBEvent{}))

const (
	flagTTY      = 1  // FLAG_TTY in procevents.bpf.c
	flagRSSPages = 2  // FLAG_RSS_PAGES
	flagKiller   = 4  // FLAG_KILLER
	flagKernel   = 8  // FLAG_KILLER_KERNEL
	flagMoreArgs = 16 // FLAG_MORE_ARGS
)

// decode copies the raw event into the generated struct (host layout, the
// same bytes the kernel side wrote); no reflection. Fork, exit and OOM
// events stop before filename.
func decode(raw []byte) (Event, error) {
	var r procRBEvent
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&r)), eventSize), raw)
	e := Event{Kind: Kind(r.Kind), PID: int(r.Pid), PPID: int(r.Ppid), UID: int(r.Uid), MonoNS: r.MonoNs,
		StartNS: r.StartNs, Comm: cstr(r.Comm[:]), Status: r.ExitCode, RSSKB: r.RssKb,
		HaveTTY: r.Flags&flagTTY != 0, TTY: int(r.TtyNr), SID: int(r.Sid), PGRP: int(r.Pgrp)}
	if e.Kind == Exit && r.Flags&flagKiller != 0 {
		e.HaveKiller, e.KillerKernel = true, r.Flags&flagKernel != 0
		e.KillerPID, e.KillerUID, e.KillerComm = int(r.KillerPid), int(r.KillerUid), cstr(r.KillerComm[:])
	}
	if r.Flags&flagRSSPages != 0 {
		e.RSSKB = r.RssKb * uint64(os.Getpagesize()/1024)
	}
	if e.Kind == ExecFail {
		e.CPU, e.Ret = int(r.Cpu), int(r.Ret)
		e.Filename = cstr(r.Filename[:])
		args := unsafe.Slice((*byte)(unsafe.Pointer(&r.Args[0])), min(int(r.ArgsLen), ArgsMax+1))
		if r.Flags&flagMoreArgs != 0 { // BCC's execsnoop prints "..." as one more argument
			args = append(append([]byte(nil), args...), "...\x00"...)
		}
		e.Cmdline, e.Argv0Len = procfs.ParseCmdline(args), procfs.Argv0Len(args)
		e.ArgsLen = len(args)
		e.ArgsExact = ExactArgs(args)
	}
	if e.Kind == Exec {
		e.CPU = int(r.Cpu)
		e.Filename = cstr(r.Filename[:])
		n := min(int(r.ArgsLen), ArgsMax)
		args := unsafe.Slice((*byte)(unsafe.Pointer(&r.Args[0])), n)
		e.Cmdline, e.Argv0Len = procfs.ParseCmdline(args), procfs.Argv0Len(args)
		e.ArgsTruncated, e.ArgsLen = int(r.ArgsLen) > ArgsMax, int(r.ArgsLen)
		if !e.ArgsTruncated {
			e.ArgsExact = ExactArgs(args)
		}
	}
	return e, nil
}

// ExactArgs returns an argument area (each argument NUL-terminated) as its
// arguments separated by NULs when joining them with spaces would lose
// where they start: an argument holds a space or is empty. Otherwise "".
func ExactArgs(b []byte) string {
	if len(b) == 0 || b[len(b)-1] != 0 {
		return "" // cut short (or nothing): no reliable end
	}
	body := b[:len(b)-1] // a lone empty argument stays "" (as no arguments)
	if len(body) == 0 || bytes.IndexByte(body, ' ') < 0 && !bytes.Contains(b, []byte{0, 0}) && body[0] != 0 {
		return ""
	}
	return string(body)
}

// cstr converts a NUL-terminated C string.
func cstr(c []int8) string {
	b := unsafe.Slice((*byte)(unsafe.Pointer(&c[0])), len(c))
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}
