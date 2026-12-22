package rtnl

import (
	"encoding/binary"
	"net"
	"net/netip"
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

// TestRouteOIF: a local address goes through lo; the default route's
// device for an outside address when there is one.
func TestRouteOIF(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	oif, err := RouteOIF(netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Skipf("rtnetlink: %v", err)
	}
	if oif != lo.Index {
		t.Errorf("127.0.0.1 through %d, want lo (%d)", oif, lo.Index)
	}
	if oif, err := RouteOIF(netip.MustParseAddr("::ffff:127.0.0.1"), netip.Addr{}); err != nil || oif != lo.Index {
		t.Errorf("mapped 127.0.0.1: %d %v", oif, err)
	}
	if _, err := RouteOIF(netip.MustParseAddr("192.0.2.1"), netip.Addr{}); err != nil {
		t.Logf("192.0.2.1: %v (no default route?)", err)
	}
}
