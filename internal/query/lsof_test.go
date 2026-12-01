package query

import "testing"

// TestPacketNode: a packet socket's recorded name is split as lsof prints
// it, the protocol in NODE; other rows are left alone.
func TestPacketNode(t *testing.T) {
	x := LsofRow{Type: "pack", Node: "66705", Name: "ARP type=SOCK_DGRAM"}
	packetNode(&x)
	if x.Node != "ARP" || x.Name != "type=SOCK_DGRAM" {
		t.Errorf("pack: %q %q", x.Node, x.Name)
	}
	y := LsofRow{Type: "unix", Node: "7", Name: "/run/x type=STREAM (LISTEN)"}
	packetNode(&y)
	if y.Node != "7" || y.Name != "/run/x type=STREAM (LISTEN)" {
		t.Errorf("unix changed: %q %q", y.Node, y.Name)
	}
}

// TestLsofAddr: lsof 4.99's addresses (2026-12-01, desktop): an IPv4-mapped
// peer of a dual-stack socket (GSConnect) prints as IPv4, as netstat does;
// ss keeps [::ffff:...].
func TestLsofAddr(t *testing.T) {
	for _, c := range []struct {
		addr string
		port int
		want string
	}{
		{"192.168.1.12", 1716, "192.168.1.12:1716"},
		{"::ffff:192.168.1.12", 1716, "192.168.1.12:1716"},
		{"::ffff:0.0.0.0", 0, "*:*"},
		{"::", 1716, "*:1716"},
		{"fe80::1", 22, "[fe80::1]:22"},
	} {
		if got := lsofAddr(c.addr, c.port); got != c.want {
			t.Errorf("%s %d: %q, want %q", c.addr, c.port, got, c.want)
		}
	}
	if got := inetName("tcp", "::ffff:192.168.1.12", 1716, "::ffff:192.168.1.8", 40736, 1); got != "192.168.1.12:1716->192.168.1.8:40736 (ESTABLISHED)" {
		t.Errorf("inetName: %q", got)
	}
}
