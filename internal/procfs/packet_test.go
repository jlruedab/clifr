package procfs

import "testing"

// TestParseNetPacket: lsof 4.99's NODE and NAME of the packet sockets on the
// desktop (2026-12-01): NetworkManager's ARP, wpa_supplicant's PAE and TDLS;
// an unknown protocol and socket type as lsof prints them.
func TestParseNetPacket(t *testing.T) {
	in := "sk               RefCnt Type Proto  Iface R Rmem   User   Inode\n" +
		"0000000000000000 3      2    888e   0     1 0      0      32604 \n" +
		"0000000000000000 3      2    890d   4     1 0      0      32611 \n" +
		"0000000000000000 3      2    0806   4     1 0      0      66705 \n" +
		"0000000000000000 3      3    0003   0     1 0      0      70000 \n" +
		"0000000000000000 3      9    1234   0     1 0      0      70001 \n" +
		"bad line\n"
	want := map[uint64]string{32604: "PAE type=SOCK_DGRAM", 32611: "TDLS type=SOCK_DGRAM", 66705: "ARP type=SOCK_DGRAM",
		70000: "ALL type=SOCK_RAW", 70001: "4660 type=unknown"}
	got := ParseNetPacket([]byte(in))
	if len(got) != len(want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for ino, w := range want {
		if got[ino] != w {
			t.Errorf("inode %d: %q, want %q", ino, got[ino], w)
		}
	}
}
