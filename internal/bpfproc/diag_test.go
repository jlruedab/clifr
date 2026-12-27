package bpfproc

// Temporary diagnostic (arm64-test branch only): what bpf_probe_read_user_str
// returns for empty and short strings, and where a failed exec's arguments stop.

import (
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
)

type diagVal struct {
	Ptr, Ret, Tgid uint64
	Dst            [128]byte
}

func TestDiagUserStr(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: uint32(unsafe.Sizeof(diagVal{})), MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.Kprobe, License: "GPL", Instructions: asm.Instructions{
		asm.StoreImm(asm.RFP, -4, 0, asm.Word),
		asm.LoadMapPtr(asm.R1, m.FD()),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -4),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "out"),
		asm.Mov.Reg(asm.R6, asm.R0),
		asm.FnGetCurrentPidTgid.Call(),
		asm.RSh.Imm(asm.R0, 32),
		asm.LoadMem(asm.R1, asm.R6, 16, asm.DWord),
		asm.JNE.Reg(asm.R0, asm.R1, "out"),
		asm.LoadMem(asm.R3, asm.R6, 0, asm.DWord),
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Add.Imm(asm.R1, 24),
		asm.Mov.Imm(asm.R2, 128),
		asm.FnProbeReadUserStr.Call(),
		asm.StoreMem(asm.R6, 8, asm.R0, asm.DWord),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("out"),
		asm.Return(),
	}})
	if err != nil {
		t.Fatalf("load: %+v", err)
	}
	defer p.Close()
	l, err := link.Kprobe("sys_getppid", p, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	buf := make([]byte, 4096)
	read := func(off int, s string) int64 {
		for i := range buf {
			buf[i] = 'Z'
		}
		copy(buf[off:], s+"\x00three\x00")
		v := diagVal{Ptr: uint64(uintptr(unsafe.Pointer(&buf[off]))), Ret: 9999, Tgid: uint64(os.Getpid())}
		if err := m.Put(uint32(0), &v); err != nil {
			t.Fatal(err)
		}
		syscall.Getppid()
		if err := m.Lookup(uint32(0), &v); err != nil {
			t.Fatal(err)
		}
		runtime.KeepAlive(buf)
		return int64(v.Ret)
	}
	for _, s := range []string{"", "a", "one arg", "12345678"} {
		var got []int64
		for off := range 16 {
			got = append(got, read(off, s))
		}
		t.Logf("DIAG user_str %q (want %d) at offsets 0-15: %v", s, len(s)+1, got)
	}
}

func TestDiagExecFail(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	s, err := Open(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, args := range [][]string{{"one arg", "", "three"}, {"", "two"}, {"a", "", "b", "", "c"}, {"one", "two", "three"}, {"one", "two", ""}, {"", "", ""}} {
		exec.Command("/nonexistent/diag", args...).Run()
		found := false
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline) && !found; {
			if e, err := s.Read(200 * time.Millisecond); err == nil && e.Kind == ExecFail && e.Filename == "/nonexistent/diag" {
				found = true
				t.Logf("DIAG exec %q: args_len %d, %q", args, e.ArgsLen, e.Cmdline)
			}
		}
		if !found {
			t.Logf("DIAG exec %q: no event", args)
		}
	}
}
