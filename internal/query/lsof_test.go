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
