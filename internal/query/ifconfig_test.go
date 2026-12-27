package query

import (
	"strings"
	"testing"
)

// netstat -iea in the Rocky 8 VM (net-tools 2.10-alpha, 2026-12-08), a
// selection, and the desktop's e1000e device line (net-tools 2.10, Ubuntu).
func TestNetstatIfaceLongLayout(t *testing.T) {
	ext := func(typ int, addr []byte, qlen int64) *IfaceExt {
		e := &IfaceExt{TxQueueLen: qlen, hw: hwTypeOf(typ, false)}
		hw := make([]byte, 32)
		copy(hw, addr)
		if e.hw.print != nil {
			e.HWAddr = e.hw.print(hw)
		}
		return e
	}
	dummy := ext(arphrdEther, []byte{0x22, 0xeb, 0xa8, 0xa3, 0xeb, 0x3d}, 1000)
	dummy.Inet, dummy.Netmask, dummy.Broadcast = "10.97.0.1", "255.255.255.0", "0.0.0.0"
	dummy.Inet6 = []IfaceInet6{{"2001:db8::1", 64, 0}, {"fe80::20eb:a8ff:fea3:eb3d", 64, 0x20}, {"fec0::5", 64, 0x40}}
	dummy.TxBytes = 3172892
	lo := ext(arphrdLoop, nil, 1000)
	lo.Inet, lo.Netmask = "127.0.0.1", "255.0.0.0"
	lo.Inet6 = []IfaceInet6{{"::1", 128, 0x10}}
	lo.RxBytes, lo.TxBytes = 329899, 329899
	alias := ext(arphrdLoop, nil, 1000)
	alias.Inet, alias.Netmask = "10.99.99.1", "255.255.255.255"
	tun := ext(0xfffe, nil, 500)
	tun.Inet, tun.Netmask, tun.Dest = "10.98.0.1", "255.255.255.255", "10.98.0.2"
	gre := ext(778, []byte{10, 97, 0, 1}, 1000)
	eth := ext(arphrdEther, []byte{0x10, 0x98, 0x19, 0x15, 0x58, 0x0a}, 1000)
	eth.MapIRQ, eth.MapMem, eth.MapMemEnd = 19, 0x7e180000, 0x7e1a0000
	lines := []IfaceLine{
		{Name: "dummy2", MTU: 1500, Stats: true, TxOK: 2206, Flags: 195, IfaceExt: dummy},
		{Name: "enp0s31f6", MTU: 1500, Stats: true, Flags: 4099, IfaceExt: eth},
		{Name: "gre9", MTU: 1476, Stats: true, TxOK: 3, Flags: 209, IfaceExt: gre},
		{Name: "ipip9", MTU: 1480, Stats: true, Flags: 209, IfaceExt: ext(arphrdTunnel, nil, 1000)},
		{Name: "lo", MTU: 65536, Stats: true, RxOK: 961, TxOK: 961, Flags: 73, IfaceExt: lo},
		{Name: "lo:1", MTU: 65536, Flags: 73, IfaceExt: alias},
		{Name: "sit9", MTU: 1480, Stats: true, Flags: 144, IfaceExt: ext(arphrdSit, nil, 1000)},
		{Name: "tun9", MTU: 1500, Stats: true, Flags: 4241, IfaceExt: tun},
	}
	gre.TxBytes = 168
	var b strings.Builder
	PrintNetstatIfaceLong(&b, lines, UnitsIEC, false)
	want := `Kernel Interface table
dummy2: flags=195<UP,BROADCAST,RUNNING,NOARP>  mtu 1500
        inet 10.97.0.1  netmask 255.255.255.0  broadcast 0.0.0.0
        inet6 2001:db8::1  prefixlen 64  scopeid 0x0<global>
        inet6 fe80::20eb:a8ff:fea3:eb3d  prefixlen 64  scopeid 0x20<link>
        inet6 fec0::5  prefixlen 64  scopeid 0x40<site>
        ether 22:eb:a8:a3:eb:3d  txqueuelen 1000  (Ethernet)
        RX packets 0  bytes 0 (0.0 B)
        RX errors 0  dropped 0  overruns 0  frame 0
        TX packets 2206  bytes 3172892 (3.0 MiB)
        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0

enp0s31f6: flags=4099<UP,BROADCAST,MULTICAST>  mtu 1500
        ether 10:98:19:15:58:0a  txqueuelen 1000  (Ethernet)
        RX packets 0  bytes 0 (0.0 B)
        RX errors 0  dropped 0  overruns 0  frame 0
        TX packets 0  bytes 0 (0.0 B)
        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0
        device interrupt 19  memory 0x7e180000-7e1a0000  

gre9: flags=209<UP,POINTOPOINT,RUNNING,NOARP>  mtu 1476
        unspec 0A-61-00-01-00-00-00-00-00-00-00-00-00-00-00-00  txqueuelen 1000  (UNSPEC)
        RX packets 0  bytes 0 (0.0 B)
        RX errors 0  dropped 0  overruns 0  frame 0
        TX packets 3  bytes 168 (168.0 B)
        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0

ipip9: flags=209<UP,POINTOPOINT,RUNNING,NOARP>  mtu 1480
        tunnel   txqueuelen 1000  (IPIP Tunnel)
        RX packets 0  bytes 0 (0.0 B)
        RX errors 0  dropped 0  overruns 0  frame 0
        TX packets 0  bytes 0 (0.0 B)
        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0

lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0
        inet6 ::1  prefixlen 128  scopeid 0x10<host>
        loop  txqueuelen 1000  (Local Loopback)
        RX packets 961  bytes 329899 (322.1 KiB)
        RX errors 0  dropped 0  overruns 0  frame 0
        TX packets 961  bytes 329899 (322.1 KiB)
        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0

lo:1: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 10.99.99.1  netmask 255.255.255.255
        loop  txqueuelen 1000  (Local Loopback)

sit9: flags=144<POINTOPOINT,NOARP>  mtu 1480
        sit  txqueuelen 1000  (IPv6-in-IPv4)
        RX packets 0  bytes 0 (0.0 B)
        RX errors 0  dropped 0  overruns 0  frame 0
        TX packets 0  bytes 0 (0.0 B)
        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0

tun9: flags=4241<UP,POINTOPOINT,NOARP,MULTICAST>  mtu 1500
        inet 10.98.0.1  netmask 255.255.255.255  destination 10.98.0.2
        unspec 00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00  txqueuelen 500  (UNSPEC)
        RX packets 0  bytes 0 (0.0 B)
        RX errors 0  dropped 0  overruns 0  frame 0
        TX packets 0  bytes 0 (0.0 B)
        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0

`
	if b.String() != want {
		t.Errorf("netstat -iea:\n%s\nwant:\n%s", b.String(), want)
	}
}

// The byte counts' units: upstream's (RHEL), Ubuntu's patches (captures:
// 3172892 is 3.0 MiB on Rocky 8 and 3.1 MB on Ubuntu 22.04 and 24.04).
func TestIfconfigUnits(t *testing.T) {
	for _, c := range []struct {
		n     int64
		units string
		want  string
	}{
		{0, UnitsIEC, "0.0 B"}, {1024, UnitsIEC, "1024.0 B"}, {1025, UnitsIEC, "1.0 KiB"},
		{586491, UnitsIEC, "572.7 KiB"}, {3172892, UnitsIEC, "3.0 MiB"}, {26794193, UnitsIEC, "25.5 MiB"},
		{2732208779, UnitsIEC, "2.5 GiB"}, {1 << 61, UnitsIEC, "2.0 EiB"},
		{1000, UnitsUbuntu, "1000.0 B"}, {1001, UnitsUbuntu, "1.0 KB"}, {3172892, UnitsUbuntu, "3.1 MB"},
		{2732208779, UnitsUbuntu, "2.7 GB"}, {2_500_000_000_000_000_000, UnitsUbuntu, "0.2 EB"},
		{3172892, UnitsUbuntu2204, "3.1 MB"}, {2_500_000_000_000_000_000, UnitsUbuntu2204, "250.0 PB"},
		{2_000_000_000_000_000, UnitsUbuntu2204, "2.0 PB"},
	} {
		if got := shortBytes(c.n, c.units); got != c.want {
			t.Errorf("shortBytes(%d, %q) = %q, want %q", c.n, c.units, got, c.want)
		}
	}
}

func TestIfaceLongFlags(t *testing.T) {
	for f, want := range map[int64]string{0: "flags=0<", 0x2000: "flags=8192", 0x8001: "flags=-32767<UP,DYNAMIC>",
		0x1043: "flags=4163<UP,BROADCAST,RUNNING,MULTICAST>"} {
		if got := ifaceLongFlags(f); got != want {
			t.Errorf("ifaceLongFlags(%#x) = %q, want %q", f, got, want)
		}
	}
	if hwTypeOf(arphrdIB, true) != hwUnspec || hwTypeOf(arphrdIB, false).name != "infiniband" || hwTypeOf(0xfffe, false) != hwUnspec {
		t.Error("hwTypeOf")
	}
}
