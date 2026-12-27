package sockdiag

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// diagMsg builds one netlink message carrying an inet_diag_msg.
func diagMsg(seq uint32, fam uint8, state uint8, laddr, raddr netip.Addr, lport, rport uint16, rq, wq, uid, inode uint32) []byte {
	ne := binary.NativeEndian
	m := make([]byte, 16+msgLen+8) // +8: a trailing attribute we must skip
	ne.PutUint32(m[0:], uint32(len(m)))
	ne.PutUint16(m[4:], sockDiagByFamily)
	ne.PutUint32(m[8:], seq)
	d := m[16:]
	d[0], d[1] = fam, state
	binary.BigEndian.PutUint16(d[4:], lport)
	binary.BigEndian.PutUint16(d[6:], rport)
	la, ra := laddr.As16(), raddr.As16()
	if fam == unix.AF_INET {
		l4, r4 := laddr.As4(), raddr.As4()
		copy(d[8:], l4[:])
		copy(d[24:], r4[:])
	} else {
		copy(d[8:], la[:])
		copy(d[24:], ra[:])
	}
	ne.PutUint32(d[40:], 1) // ifindex
	ne.PutUint32(d[56:], rq)
	ne.PutUint32(d[60:], wq)
	ne.PutUint32(d[64:], uid)
	ne.PutUint32(d[68:], inode)
	return m
}

func doneMsg(seq uint32) []byte {
	m := make([]byte, 20)
	binary.NativeEndian.PutUint32(m[0:], 20)
	binary.NativeEndian.PutUint16(m[4:], unix.NLMSG_DONE)
	binary.NativeEndian.PutUint32(m[8:], seq)
	return m
}

func TestParseMessages(t *testing.T) {
	lo := netip.MustParseAddr("127.0.0.1")
	v6 := netip.MustParseAddr("2001:db8::1")
	var buf []byte
	buf = append(buf, diagMsg(7, unix.AF_INET, 10, lo, netip.IPv4Unspecified(), 7777, 0, 3, 128, 1000, 98765)...)
	buf = append(buf, diagMsg(6, unix.AF_INET, 1, lo, lo, 1, 2, 0, 0, 0, 1)...) // other seq: ignored
	buf = append(buf, diagMsg(7, unix.AF_INET6, 1, v6, v6, 443, 50000, 1, 2, 0, 555)...)
	out, done, err := ParseMessages(buf, 7, unix.IPPROTO_TCP, nil)
	if err != nil || done || len(out) != 2 {
		t.Fatalf("out=%v done=%v err=%v", out, done, err)
	}
	want := Socket{Proto: "tcp", Family: 4, State: 10, LAddr: lo, LPort: 7777, RAddr: netip.IPv4Unspecified(),
		IfIndex: 1, RxQ: 3, TxQ: 128, UID: 1000, Inode: 98765}
	if out[0] != want {
		t.Errorf("got  %+v\nwant %+v", out[0], want)
	}
	if out[1].Family != 6 || out[1].LAddr != v6 || out[1].RPort != 50000 || out[1].Inode != 555 {
		t.Errorf("v6: %+v", out[1])
	}
	_, done, err = ParseMessages(doneMsg(7), 7, unix.IPPROTO_TCP, nil)
	if !done || err != nil {
		t.Errorf("done=%v err=%v", done, err)
	}
}

func TestParseProcNet(t *testing.T) {
	socks, err := ReadProcNet("../procfs/testdata/proc")
	if err != nil {
		t.Fatal(err)
	}
	if len(socks) != 5 {
		t.Fatalf("got %d sockets: %+v", len(socks), socks)
	}
	l := socks[0]
	if l.State != 10 || l.LAddr.String() != "127.0.0.1" || l.LPort != 7777 || l.RxQ != 3 || l.TxQ != 0 || l.Inode != 98765 || l.UID != 1000 {
		t.Errorf("listen: %+v", l)
	}
	e := socks[1]
	if e.State != 1 || e.RPort != 59844 || e.TxQ != 16 || e.RxQ != 32 {
		t.Errorf("estab: %+v", e)
	}
	if tw := socks[2]; tw.State != 6 || tw.Inode != 0 {
		t.Errorf("time-wait: %+v", tw)
	}
	if m := socks[4]; m.LAddr.String() != "::ffff:127.0.0.1" || m.LPort != 5432 || m.Family != 6 {
		t.Errorf("v4-mapped: %+v", m)
	}
}

// TestDumpMatchesProcNet checks the live sock_diag dump against /proc/net on
// the listening sockets, which are stable between the two reads.
func TestDumpMatchesProcNet(t *testing.T) {
	dump, err := Dump()
	if err != nil {
		t.Skipf("sock_diag unavailable: %v", err)
	}
	pn, err := ReadProcNet("/proc")
	if err != nil {
		t.Fatal(err)
	}
	listening := func(ss []Socket) map[uint64]Socket {
		m := map[uint64]Socket{}
		for _, s := range ss {
			if s.Proto == "tcp" && s.State == 10 {
				m[s.Inode] = s
			}
		}
		return m
	}
	a, b := listening(dump), listening(pn)
	if len(a) != len(b) {
		t.Fatalf("sock_diag %d listeners, /proc/net %d", len(a), len(b))
	}
	for ino, s := range a {
		p, ok := b[ino]
		if !ok || p.LAddr != s.LAddr || p.LPort != s.LPort {
			t.Errorf("inode %d: diag %+v procnet %+v", ino, s, p)
		}
	}
}

// The kernel appends INET_DIAG_SKV6ONLY to IPv6 listening sockets.
func TestParseV6Only(t *testing.T) {
	any6 := netip.IPv6Unspecified()
	for _, v := range []byte{0, 1} {
		m := diagMsg(1, unix.AF_INET6, 10, any6, any6, 8080, 0, 0, 128, 0, 42)
		a := m[16+msgLen:] // nlattr: len 5, type 11, one byte
		binary.NativeEndian.PutUint16(a[0:], 5)
		binary.NativeEndian.PutUint16(a[2:], attrSKV6Only)
		a[4] = v
		out, _, err := ParseMessages(m, 1, unix.IPPROTO_TCP, nil)
		if err != nil || len(out) != 1 || out[0].V6Only != (v == 1) {
			t.Errorf("v6only byte %d: out=%+v err=%v", v, out, err)
		}
	}
}

// INET_DIAG_INFO carries struct tcp_info: the traffic counters at their
// offsets, in a reply to TCPDIAG_GETSOCK (DumpTraffic) as to
// SOCK_DIAG_BY_FAMILY.
func TestParseTraffic(t *testing.T) {
	lo := netip.MustParseAddr("127.0.0.1")
	for _, typ := range []uint16{sockDiagByFamily, tcpDiagGetSock} {
		base := diagMsg(1, unix.AF_INET, 1, lo, lo, 40000, 80, 0, 0, 0, 7)
		base = base[:16+msgLen]
		ne := binary.NativeEndian
		attr := make([]byte, 4+232) // struct tcp_info of Linux 6.x
		ne.PutUint16(attr[0:], uint16(len(attr)))
		ne.PutUint16(attr[2:], attrInfo)
		ne.PutUint64(attr[4+infoBytesAcked:], 1_000_000)
		ne.PutUint64(attr[4+infoBytesReceived:], 2_000_000)
		ne.PutUint32(attr[4+infoSegsOut:], 700)
		ne.PutUint32(attr[4+infoSegsIn:], 1400)
		m := append(base, attr...)
		ne.PutUint32(m[0:], uint32(len(m)))
		ne.PutUint16(m[4:], typ)
		out, _, err := ParseMessages(m, 1, unix.IPPROTO_TCP, nil)
		want := Traffic{BytesAcked: 1_000_000, BytesReceived: 2_000_000, SegsOut: 700, SegsIn: 1400}
		if err != nil || len(out) != 1 || !out[0].HasTraffic || out[0].Traffic != want {
			t.Errorf("type %d: out=%+v err=%v", typ, out, err)
		}
	}
}

// TestDumpTraffic sends bytes over a loopback connection and finds them in
// both of its sockets' counters, read in one walk.
func TestDumpTraffic(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := l.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s := <-accepted
	defer s.Close()
	const n = 300_000
	go func() { c.Write(make([]byte, n)) }()
	if _, err := io.ReadFull(s, make([]byte, n)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // the last ACK
	socks, complete, err := DumpTraffic(time.Now().Add(5*time.Second), nil)
	if err != nil {
		t.Skipf("sock_diag unavailable: %v", err)
	}
	if !complete {
		t.Fatal("not complete within 5 s")
	}
	cport := c.LocalAddr().(*net.TCPAddr).Port
	var client, server *Socket
	for i := range socks {
		switch {
		case socks[i].LPort == cport:
			client = &socks[i]
		case socks[i].RPort == cport:
			server = &socks[i]
		}
	}
	if client == nil || server == nil {
		t.Fatalf("connection not found among %d sockets", len(socks))
	}
	// bytes_acked counts the SYN too on the connecting side (snd_una moves past it).
	if !client.HasTraffic || client.Traffic.BytesAcked != n+1 || server.Traffic.BytesReceived != n {
		t.Errorf("client %+v server %+v, want %d bytes", client.Traffic, server.Traffic, n)
	}
	if client.Traffic.SegsOut == 0 || server.Traffic.SegsIn == 0 {
		t.Errorf("no segments: client %+v server %+v", client.Traffic, server.Traffic)
	}
}

// TestDumpDoneError: a dump the kernel cannot do (no CONFIG_INET_UDP_DIAG)
// ends with the error in NLMSG_DONE, not with an empty list.
func TestDumpDoneError(t *testing.T) {
	for _, c := range []struct {
		code int32
		want error
	}{{0, nil}, {-int32(unix.ENOENT), unix.ENOENT}} {
		b := make([]byte, 20)
		ne := binary.NativeEndian
		ne.PutUint32(b[0:], 20)
		ne.PutUint16(b[4:], unix.NLMSG_DONE)
		ne.PutUint32(b[8:], 5)
		ne.PutUint32(b[16:], uint32(c.code))
		_, done, err := ParseMessages(b, 5, unix.IPPROTO_UDP, nil)
		if !errors.Is(err, c.want) || done != (c.want == nil) {
			t.Errorf("code %d: done %v, %v", c.code, done, err)
		}
	}
}

// TestDumpUDPFromProc: without inet_diag for UDP, Dump takes the UDP sockets
// from /proc/net.
func TestDumpUDPFromProc(t *testing.T) {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	port := c.LocalAddr().(*net.UDPAddr).Port
	noUDPDiag.Store(true)
	defer noUDPDiag.Store(false)
	socks, err := Dump()
	if err != nil {
		t.Skip(err)
	}
	n := 0
	for _, s := range socks {
		if s.Proto == "udp" && s.LPort == port {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the UDP socket is listed %d times", n)
	}
}
