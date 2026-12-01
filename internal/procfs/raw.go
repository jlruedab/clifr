// /proc/net/raw and raw6 as lsof names raw sockets. The name follows lsof's
// code (lib/dialects/linux/dsock.c: get_raw, get_raw6 and process_proc_sock's
// raw branches; Copyright 1997 Purdue Research Foundation, written by Victor
// A. Abell; packaging/notices/lsof.txt), written anew in Go.

package procfs

import (
	"os"
	"strconv"
	"strings"
)

// ReadNetRaw maps the raw socket inodes of /proc/net/raw (file "raw") or
// /proc/net/raw6 ("raw6") to lsof's NAME (RawName).
func (f FS) ReadNetRaw(file string) (map[uint64]string, error) {
	b, err := os.ReadFile(f.path("net", file))
	if err != nil {
		return nil, err
	}
	return ParseNetRaw(b), nil
}

// ParseNetRaw parses /proc/net/raw or raw6: "sl local_address rem_address
// (raw6: remote_address) st ... inode ...", the addresses and the state as
// the kernel prints them (hex); lsof keeps the first record of an inode.
func ParseNetRaw(b []byte) map[uint64]string {
	out := map[uint64]string{}
	lines := strings.Split(string(b), "\n")
	if len(lines) == 0 {
		return out
	}
	h := strings.Fields(lines[0])
	if len(h) < 12 || h[1] != "local_address" || (h[2] != "rem_address" && h[2] != "remote_address") || h[3] != "st" || h[11] != "inode" {
		return out // a format lsof does not read either
	}
	for _, l := range lines[1:] {
		fs := strings.Fields(l)
		if len(fs) < 10 {
			continue
		}
		ino, err := strconv.ParseUint(fs[9], 0, 64)
		if err != nil {
			continue
		}
		if _, ok := out[ino]; ok {
			continue
		}
		out[ino] = RawName(fs[1], fs[2], fs[3])
	}
	return out
}

// RawName is lsof's NAME of a raw socket: "LOCAL->REMOTE st=ST", each part
// left out when empty (the state without its space when nothing precedes it).
func RawName(local, remote, state string) string {
	var b strings.Builder
	b.WriteString(local)
	if remote != "" {
		b.WriteString("->" + remote)
	}
	if state != "" {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString("st=" + state)
	}
	return b.String()
}
