package query

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

// Each kind's parameters as the real ip printed them, from what clifrd
// recorded on the same host (testdata/iplink/linkinfo.tsv). Bridge timers ran
// on between the two.
func TestLinkInfo(t *testing.T) {
	d, err := os.ReadFile("testdata/iplink/linkinfo.tsv")
	if err != nil {
		t.Fatal(err)
	}
	timer := regexp.MustCompile(`(_timer) +\d+\.\d\d`)
	kinds := map[string]int{}
	for _, l := range strings.Split(strings.TrimRight(string(d), "\n"), "\n") {
		if strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) != 5 {
			t.Fatalf("%d fields: %s", len(f), l)
		}
		data, err := base64.StdEncoding.DecodeString(f[2])
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		printLinkInfo(&b, f[1], data, f[0], func(i uint32) string {
			for _, n := range strings.Fields(f[3]) {
				if s, ok := strings.CutPrefix(n, fmt.Sprintf("%d=", i)); ok {
					return s
				}
			}
			return fmt.Sprintf("if%d", i)
		})
		want := strings.ReplaceAll(f[4], `\n`, "\n")
		if got := timer.ReplaceAllString(b.String(), "$1 T"); got != timer.ReplaceAllString(want, "$1 T") {
			t.Errorf("%s %s:\ngot  %q\nwant %q", f[0], f[1], got, want)
		}
		kinds[f[1]]++
		// Cut or damaged attributes: anything but a panic.
		for i := range data {
			printLinkInfo(&strings.Builder{}, f[1], data[:i], "", func(uint32) string { return "" })
			c := append([]byte(nil), data...)
			c[i] ^= 0xff
			printLinkInfo(&strings.Builder{}, f[1], c, "", func(uint32) string { return "" })
		}
	}
	for _, k := range []string{"bridge", "bridge_slave", "bond", "bond_slave", "vlan", "vxlan", "macvlan", "macvtap", "tun"} {
		if kinds[k] == 0 {
			t.Errorf("no case for %s", k)
		}
	}
}

func nla(typ uint16, data ...byte) []byte {
	b := binary.NativeEndian.AppendUint16(nil, uint16(4+len(data)))
	b = append(binary.NativeEndian.AppendUint16(b, typ), data...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func le(v ...uint32) (b []byte) {
	for _, x := range v {
		b = binary.NativeEndian.AppendUint32(b, x)
	}
	return b
}

// What the captures do not have, from iproute2's source: fields newer than
// their kernels, and the same attributes by an older release.
func TestLinkInfoReleases(t *testing.T) {
	join := func(p ...[]byte) (b []byte) {
		for _, x := range p {
			b = append(b, x...)
		}
		return b
	}
	for _, c := range []struct {
		kind, release string
		data          []byte
		want          string
	}{
		{"bridge", "", join(nla(5, le(1)...), nla(50, le(1)...)), "stp_state 1 stp_mode user "},
		{"bridge", "7.0", join(nla(5, le(1)...), nla(50, le(1)...)), "stp_state 1 "},
		{"bridge", "", nla(46, le(0x15, 0x1f)...), "no_linklocal_learn 1 mcast_vlan_snooping 0 mst_enabled 1 mdb_offload_fail_notification 0 fdb_local_vlan_0 1 "},
		{"bridge", "6.17", nla(46, le(0x15, 0x1f)...), "no_linklocal_learn 1 mcast_vlan_snooping 0 mst_enabled 1 mdb_offload_fail_notification 0 "},
		{"bridge", "5.15", nla(46, le(0x15, 0x1f)...), ""},
		{"bridge", "", nla(0x8000|47, join(nla(1, 10, 0, 0, 1), nla(2, le(3)...), nla(3, join(le(0x0b532b80), le(0))...))...),
			"mcast_querier_ipv4_addr 10.0.0.1 mcast_querier_ipv4_port 3 mcast_querier_ipv4_other_timer 190ms "},
		{"bond", "", join(nla(22, 3), nla(33, 1), nla(34, 1)), "lacp_strict on broadcast_neighbor on ad_select actor_port_prio "},
		{"bond", "6.17", join(nla(22, 3), nla(33, 1), nla(34, 1)), "ad_select UNKNOWN "},
		{"bond_slave", "", join(nla(10, 9, 0), nla(11, 0), nla(12, 7)), "churn_actor_state MONITOR churn_partner_state 7 actor_port_prio 9 "},
		{"vlan", "", nla(1, 5, 0), "protocol 802.1q id 5 "},
		{"vlan", "", join(nla(1, 5, 0), nla(2, le(0x2c, 0xffffffff)...)), "protocol 802.1q id 5 <MVRP,LOOSE_BINDING,20> "},
		{"vlan", "", nla(2, le(1, 1)...), ""}, // no id: nothing
		{"vrf", "", nla(1, 5, 0, 0, 0), ""},
		{"tun", "", join(nla(3, 1), nla(4, 1), nla(5, 0), nla(7, 1), nla(8, le(2)...), nla(9, le(1)...), nla(6, 1)),
			"type tun pi on vnet_hdr off multi_queue numqueues 2 numdisabled 1 persist on "},
	} {
		var b strings.Builder
		printLinkInfo(&b, c.kind, c.data, c.release, func(i uint32) string { return fmt.Sprintf("if%d", i) })
		if b.String() != c.want {
			t.Errorf("%s %q: got %q, want %q", c.kind, c.release, b.String(), c.want)
		}
	}
	for _, c := range []struct {
		have, want string
		is         bool
	}{{"", "7.3", true}, {"6.17", "6.4", true}, {"6.2", "6.17", false}, {"7.0", "6.18", true}, {"5.15", "6.1", false}, {"6.4", "6.4", true}} {
		if ipSince(c.have, c.want) != c.is {
			t.Errorf("ipSince(%q, %q) = %v", c.have, c.want, !c.is)
		}
	}
}
