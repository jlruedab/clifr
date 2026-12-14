package verify

import (
	"strings"
	"testing"
)

// TestCompareLslocks: a size read at another moment is churn, even when it
// widens the SIZE column; a size on one side only is a difference.
func TestCompareLslocks(t *testing.T) {
	real := "" +
		"COMMAND           PID  TYPE  SIZE MODE  M START END PATH\n" +
		"cron              688 FLOCK    4B WRITE 0     0   0 /run/crond.pid\n" +
		"atop              751 POSIX 71.7K READ  0     0   0 /run/pacct_shadow.d/0000000000.paf\n" +
		"snapd             712 FLOCK   12B WRITE 0     0   0 /var/lib/snapd/state.lock\n"
	recon := "" +
		"COMMAND           PID  TYPE SIZE MODE  M START END PATH\n" +
		"cron              688 FLOCK   4B WRITE 0     0   0 /run/crond.pid\n" +
		"atop              751 POSIX  68K READ  0     0   0 /run/pacct_shadow.d/0000000000.paf\n" +
		"snapd             712 FLOCK      WRITE 0     0   0 /var/lib/snapd/state.lock\n"
	res := newResult("lslocks")
	compareLslocks(&res, "lslocks", real, recon)
	if res.Real != 4 || res.Matched != 4 || res.Exact != 2 || res.ChurnChanged != 1 || res.FieldDiffs["size"] != 1 {
		t.Errorf("got real %d matched %d exact %d churn %d size %d: %v", res.Real, res.Matched, res.Exact,
			res.ChurnChanged, res.FieldDiffs["size"], res.Examples)
	}
	res = newResult("lslocks")
	compareLslocks(&res, "lslocks", real, strings.Replace(recon, "cron              688", "crond             688", 1))
	if res.Matched != 3 || res.Missing != 1 || res.Extra != 1 {
		t.Errorf("another command: matched %d missing %d extra %d", res.Matched, res.Missing, res.Extra)
	}
}

// TestCompareIfaces: netstat -i and -ie; counters may move a little, the
// layout, MTU, flags, addresses, units and the order may not differ.
func TestCompareIfaces(t *testing.T) {
	const short = "Kernel Interface table\n" +
		"Iface             MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg\n" +
		"eth0             1500   489267      0      0 0        729254      0    304      0 BMRU\n" +
		"lo              65536   112290      0      0 0        112290      0      0      0 LRU\n"
	const long = "Kernel Interface table\n" +
		"eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n" +
		"        inet 10.0.0.1  netmask 255.255.255.0  broadcast 10.0.0.255\n" +
		"        ether 02:00:00:00:00:01  txqueuelen 1000  (Ethernet)\n" +
		"        RX packets 489267  bytes 26003391 (26.0 MB)\n" +
		"        RX errors 0  dropped 0  overruns 0  frame 0\n\n" +
		"lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n" +
		"        loop  txqueuelen 1000  (Local Loopback)\n" +
		"        RX packets 5  bytes 500 (500.0 B)\n\n"
	for _, c := range []struct {
		name, base, old, new                        string
		exact, churn, missing, extra, diffs, orders int
	}{
		{"same", short, "", "", 3, 0, 0, 0, 0, 0},
		{"counter", short, "489267", "489301", 2, 1, 0, 0, 0, 0},
		{"far", short, "489267", "589301", 2, 0, 0, 0, 1, 0},
		{"mtu", short, " 1500", " 1501", 2, 0, 0, 0, 1, 0},
		{"spacing", short, "0    304", "0     304", 2, 0, 0, 0, 1, 0},
		{"heading", short, "Flg", "Flags", 2, 0, 0, 0, 1, 0},
		{"gone", short, "lo      ", "lo1     ", 2, 0, 1, 1, 0, 0},
		{"long same", long, "", "", 3, 0, 0, 0, 0, 0},
		{"long counter", long, "489267  bytes 26003391 (26.0 MB)", "489300  bytes 26083391 (26.1 MB)", 2, 1, 0, 0, 0, 0},
		{"long units", long, "26.0 MB", "24.7 MiB", 2, 0, 0, 0, 1, 0},
		{"long no address", long, "        inet 10.0.0.1  netmask 255.255.255.0  broadcast 10.0.0.255\n", "", 2, 0, 0, 0, 4, 0},
		{"long mtu", long, "mtu 1500", "mtu 1501", 2, 0, 0, 0, 1, 0},
	} {
		isLong := strings.HasPrefix(c.name, "long")
		out := c.base
		if c.old != "" {
			if out = strings.Replace(c.base, c.old, c.new, 1); out == c.base {
				t.Fatalf("%s: nothing replaced", c.name)
			}
		}
		rec, rank := parseIfaces(c.base, isLong)
		res := newResult("netstat")
		compareIfaces(&res, out, rec, rank, isLong)
		diffs := 0
		for k, n := range res.FieldDiffs {
			if k != "order" {
				diffs += n
			}
		}
		if res.Exact != c.exact || res.ChurnChanged != c.churn || res.Missing != c.missing || res.Extra != c.extra || diffs != c.diffs || res.FieldDiffs["order"] != c.orders {
			t.Errorf("%s: %+v", c.name, res)
		}
	}
	// The same interfaces in another order.
	l := strings.SplitAfter(short, "\n")
	rec, rank := parseIfaces(short, false)
	res := newResult("netstat")
	compareIfaces(&res, l[0]+l[1]+l[3]+l[2], rec, rank, false)
	if res.Exact != 3 || res.FieldDiffs["order"] != 2 {
		t.Errorf("order: %+v", res)
	}
}

func TestKindLine(t *testing.T) {
	for in, want := range map[string]string{
		"    gre remote any local any ttl inherit addrgenmode eui64 numtxqueues 1": "    gre addrgenmode eui64 numtxqueues 1",
		"    vrf table 10 numtxqueues 1":                                           "    vrf numtxqueues 1",
		"    bridge forward_delay 1500 addrgenmode eui64":                          "    bridge forward_delay 1500 addrgenmode eui64",
		"    bond_slave state ACTIVE addrgenmode eui64":                            "    bond_slave state ACTIVE addrgenmode eui64",
		"      egress-qos-map { 0:7 } addrgenmode eui64":                           "      egress-qos-map { 0:7 } addrgenmode eui64",
		"    inet 10.0.0.1/24 scope global eth0":                                   "    inet 10.0.0.1/24 scope global eth0",
		"     1024 7 0 0 0 0":                                                      "     1024 7 0 0 0 0",
	} {
		if got := kindLine(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
