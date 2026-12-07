package rtnl

import (
	"encoding/binary"
	"testing"
)

// The machine's own interfaces: lo is always there, with its address and
// statistics.
func TestDump(t *testing.T) {
	links, err := Dump()
	if err != nil {
		t.Skip(err) // no rtnetlink here
	}
	var lo *Link
	for i := range links {
		if links[i].Name == "lo" {
			lo = &links[i]
		}
	}
	if lo == nil {
		t.Fatalf("no lo among %d links", len(links))
	}
	if lo.Index != 1 || lo.Type != 772 || lo.MTU <= 0 || len(lo.Address) != 6 || len(lo.Stats) != statsWithOtherhost || lo.Qdisc == "" {
		t.Errorf("lo: %+v", *lo)
	}
}

// TestParseLinkMap: IFLA_MAP (ifconfig's "device interrupt ... memory ...").
func TestParseLinkMap(t *testing.T) {
	ne := binary.NativeEndian
	m := make([]byte, ifinfomsgLen)
	ne.PutUint16(m[2:], 1) // ARPHRD_ETHER
	ne.PutUint32(m[4:], 2)
	attr := func(typ int, v []byte) {
		a := make([]byte, rtaHdrLen, rtaHdrLen+len(v)+3)
		ne.PutUint16(a, uint16(rtaHdrLen+len(v)))
		ne.PutUint16(a[2:], uint16(typ))
		a = append(a, v...)
		for len(a)%4 != 0 {
			a = append(a, 0)
		}
		m = append(m, a...)
	}
	attr(iflaIfname, []byte("enp0s31f6\x00"))
	ifmap := make([]byte, 32)
	ne.PutUint64(ifmap, 0x7e180000)
	ne.PutUint64(ifmap[8:], 0x7e1a0000)
	ne.PutUint16(ifmap[24:], 19)
	ifmap[26] = 3
	attr(iflaMap, ifmap)
	lk, ok := parseLink(m)
	if !ok || lk.Name != "enp0s31f6" || lk.MapMemStart != 0x7e180000 || lk.MapMemEnd != 0x7e1a0000 || lk.MapBaseAddr != 0 ||
		lk.MapIRQ != 19 || lk.MapDMA != 3 {
		t.Errorf("%+v", lk)
	}
	if lk, _ := parseLink(m[:ifinfomsgLen]); lk.MapIRQ != -1 || lk.MapMemStart != -1 {
		t.Errorf("without IFLA_MAP: %d %d, want -1", lk.MapIRQ, lk.MapMemStart)
	}
}
