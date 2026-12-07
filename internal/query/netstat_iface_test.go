package query

import (
	"slices"
	"strings"
	"testing"
)

// nstrcmp's order, as netstat -i lists interfaces (captured on the
// desktop, 2026-12-07: dummy2 before dummy10, lo:1 after lo).
func TestNstrcmp(t *testing.T) {
	names := []string{"wlp0s20f3", "lo:1", "vnet25", "dummy10", "lo", "vnet3", "docker0", "dummy2", "eth0:10", "eth0:2", "eth0", "enp0s31f6", "enp0s13f0u4u4"}
	slices.SortStableFunc(names, nstrcmp)
	want := "docker0 dummy2 dummy10 enp0s13f0u4u4 enp0s31f6 eth0 eth0:2 eth0:10 lo lo:1 vnet3 vnet25 wlp0s20f3"
	if got := strings.Join(names, " "); got != want {
		t.Errorf("order:\n%s\nwant:\n%s", got, want)
	}
	if nstrcmp("eth0", "eth0") != 0 || nstrcmp("eth01", "eth1") == 0 {
		t.Error("nstrcmp: equal names")
	}
}

// netstat -ia in the AlmaLinux 9 VM (net-tools 2.0 2016 snapshot, 15-column
// names) and Ubuntu 22.04 (1.60+git20181103, 8 columns), 2026-12-07.
func TestNetstatIfaceLayout(t *testing.T) {
	lines := []IfaceLine{
		{Name: "dummy2", MTU: 1500, Stats: true, TxOK: 3, Flags: 0xc3},
		{Name: "dummy10", MTU: 1500, Stats: true, Flags: 0x82},
		{Name: "eth0", MTU: 1500, Stats: true, RxOK: 222, RxDrp: 49, TxOK: 87, Flags: 0x1043},
		{Name: "lo", MTU: 65536, Stats: true, RxOK: 12, TxOK: 12, Flags: 0x49},
		{Name: "lo:1", MTU: 65536, Flags: 0x49},
		{Name: "x", Stats: true},
	}
	for i := range lines {
		lines[i].FlagStr = ifaceFlags(lines[i].Flags)
	}
	var b strings.Builder
	PrintNetstatIface(&b, lines, false)
	want := `Kernel Interface table
Iface             MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg
dummy2           1500        0      0      0 0             3      0      0      0 BORU
dummy10          1500        0      0      0 0             0      0      0      0 BO
eth0             1500      222      0     49 0            87      0      0      0 BMRU
lo              65536       12      0      0 0            12      0      0      0 LRU
lo:1            65536      - no statistics available -                        LRU
x                   0        0      0      0 0             0      0      0      0 [NO FLAGS]
`
	if b.String() != want {
		t.Errorf("netstat -ia:\n%s\nwant:\n%s", b.String(), want)
	}
	b.Reset()
	PrintNetstatIface(&b, lines[:5], true)
	want = `Kernel Interface table
Iface      MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg
dummy2    1500        0      0      0 0             3      0      0      0 BORU
dummy10   1500        0      0      0 0             0      0      0      0 BO
eth0      1500      222      0     49 0            87      0      0      0 BMRU
lo       65536       12      0      0 0            12      0      0      0 LRU
lo:1     65536      - no statistics available -                        LRU
`
	if b.String() != want {
		t.Errorf("netstat -ia (Ubuntu 22.04):\n%s\nwant:\n%s", b.String(), want)
	}
}
