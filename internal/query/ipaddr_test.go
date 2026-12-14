package query

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"clifr/internal/store"
	"clifr/internal/testrec"
)

// A snapshot of two addresses, then a new one, a change of the first (a
// lifetime refresh) and the removal of the second.
func TestAddrsAt(t *testing.T) {
	base := int64(1_790_000_000_000)
	ip := func(s string) []byte { return netip.MustParseAddr(s).AsSlice() }
	a := func(ts int64, action string, seq int, local string, prefix int, valid int64) store.AddrRow {
		fam := 2
		if strings.Contains(local, ":") {
			fam = 10
		}
		return store.AddrRow{TS: ts, Action: action, Seq: seq, Family: fam, PrefixLen: prefix, Index: 2, Flags: 0x80,
			Local: ip(local), Address: ip(local), Metric: -1, Proto: -1, Valid: valid, Preferred: valid}
	}
	db := testrec.Open(t, nil,
		&store.Batch{Sample: store.Sample{TS: base}, Addrs: []store.AddrRow{
			a(base, "present", 0, "192.168.1.12", 24, 3600), a(base, "present", 1, "10.0.0.5", 8, lifetimeForever)}},
		&store.Batch{Sample: store.Sample{TS: base + 30_000}, Addrs: []store.AddrRow{
			a(base+10_000, "add", 1, "172.16.0.1", 16, lifetimeForever),
			a(base+20_000, "add", 2, "192.168.1.12", 24, 7200),
			a(base+25_000, "del", 3, "10.0.0.5", 8, lifetimeForever)}})
	got := func(at int64) string {
		list, err := AddrsAt(db, at)
		if err != nil {
			t.Fatal(err)
		}
		var s []string
		for _, x := range list {
			v := "forever"
			if x.Valid != lifetimeForever {
				v = strconv.FormatInt(x.Valid, 10)
			}
			s = append(s, ipString(x.Family, x.Local)+"/"+v)
		}
		return strings.Join(s, " ")
	}
	for at, want := range map[int64]string{
		base + 5_000:  "192.168.1.12/3595 10.0.0.5/forever",
		base + 15_000: "192.168.1.12/3585 10.0.0.5/forever 172.16.0.1/forever",
		base + 22_000: "192.168.1.12/7198 10.0.0.5/forever 172.16.0.1/forever",
		base + 30_000: "192.168.1.12/7190 172.16.0.1/forever",
	} {
		if g := got(at); g != want {
			t.Errorf("+%ds: %s, want %s", (at-base)/1000, g, want)
		}
	}
}

// Addresses added after the snapshot go where the kernel puts them (the
// orders are those of ip address in a network namespace, 2026-12-14).
func TestAddrOrder(t *testing.T) {
	base := int64(1_790_000_000_000)
	seq := 0
	a := func(sec int64, action, addr string, scope int, flags int64, index int) store.AddrRow {
		p := netip.MustParsePrefix(addr)
		fam := 2
		if p.Addr().Is6() {
			fam = 10
		}
		seq++
		return store.AddrRow{TS: base + sec*1000, Action: action, Seq: seq, Family: fam, PrefixLen: p.Bits(), Index: index, Scope: scope,
			Flags: flags, Local: p.Addr().AsSlice(), Address: p.Addr().AsSlice(), Metric: -1, Proto: -1, Valid: lifetimeForever, Preferred: lifetimeForever}
	}
	db := testrec.Open(t, nil,
		&store.Batch{Sample: store.Sample{TS: base}, Addrs: []store.AddrRow{
			a(0, "present", "10.1.0.1/24", 0, 0x80, 2), a(0, "present", "10.1.0.2/24", 0, 0x81, 2), a(0, "present", "fe80::1/64", 253, 0x80, 2),
			a(0, "present", "fe80::9/64", 253, 0x80, 3)}},
		&store.Batch{Sample: store.Sample{TS: base + 60_000}, Addrs: []store.AddrRow{
			a(1, "add", "fd00::2/64", 0, 0x80, 2),          // global: before the link-local one (an ssh VPN's tun0)
			a(2, "add", "fd00::3/64", 0, 0x80, 2),          // the same scope: before the older one
			a(3, "add", "fec0::1/64", 200, 0x80, 2),        // site: between them
			a(4, "add", "10.2.0.1/24", 0, 0x80, 2),         // a primary one: before the secondary
			a(5, "add", "10.3.0.1/24", 253, 0x80, 2),       // a narrower scope: before wider ones
			a(6, "add", "10.1.0.3/24", 0, 0x81, 2),         // secondary: last
			a(10, "del", "10.1.0.1/24", 0, 0x80, 2),        // its first secondary one is promoted
			a(10, "add", "10.1.0.2/24", 0, 0x80, 2),        //
			a(11, "add", "fe80::1/64", 253, 0x80|0x800, 2), // a change stays in its place
		}})
	for sec, want := range map[int64]string{
		6:  "10.3.0.1 10.1.0.1 10.2.0.1 10.1.0.2 10.1.0.3 fd00::3 fd00::2 fec0::1 fe80::1",
		20: "10.3.0.1 10.2.0.1 10.1.0.2 10.1.0.3 fd00::3 fd00::2 fec0::1 fe80::1",
	} {
		list, err := AddrsAt(db, base+sec*1000)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, fam := range []int{2, 10} { // as PrintIPAddr lists them
			for _, x := range list {
				if x.Index == 2 && x.Family == fam {
					got = append(got, ipString(x.Family, x.Local))
				}
			}
		}
		if g := strings.Join(got, " "); g != want {
			t.Errorf("+%ds: %s\nwant %s", sec, g, want)
		}
	}
}
