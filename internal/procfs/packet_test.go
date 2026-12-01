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

// TestParseNetRaw: lsof 4.99's NAME of NetworkManager's ICMPv6 raw socket on
// the desktop (2026-12-01); a raw (IPv4) line; RawName's empty parts.
func TestParseNetRaw(t *testing.T) {
	raw6 := "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n" +
		"  192: 00000000000000000000000000000000:003A 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 73990 2 0000000000000000 0\n"
	got := ParseNetRaw([]byte(raw6))
	if w := "00000000000000000000000000000000:003A->00000000000000000000000000000000:0000 st=07"; len(got) != 1 || got[73990] != w {
		t.Errorf("raw6: %v, want 73990: %q", got, w)
	}
	raw := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n" +
		"    1: 00000000:0001 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 4242 2 0000000000000000 0\n"
	if got := ParseNetRaw([]byte(raw)); got[4242] != "00000000:0001->00000000:0000 st=07" {
		t.Errorf("raw: %v", got)
	}
	if got := ParseNetRaw([]byte("sl something else\n 1: a b c\n")); len(got) != 0 {
		t.Errorf("unknown format: %v", got)
	}
	if got := RawName("", "", "07"); got != "st=07" {
		t.Errorf("RawName state only: %q", got)
	}
}
