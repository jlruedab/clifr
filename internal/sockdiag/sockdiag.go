// Package sockdiag lists TCP and UDP sockets through NETLINK_SOCK_DIAG
// (inet_diag), the interface `ss` uses. It only sees the recorder's own
// network namespace.
package sockdiag

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// Socket is one inet socket as reported by the kernel.
type Socket struct {
	Proto   string // "tcp" or "udp"
	Family  int    // 4 or 6
	State   int    // TCP state number (see StateName)
	LAddr   netip.Addr
	LPort   int
	RAddr   netip.Addr
	RPort   int
	IfIndex uint32 // bound device, 0 if none
	RxQ     uint32 // for LISTEN: current accept queue
	TxQ     uint32 // for LISTEN: backlog
	UID     uint32
	Inode   uint64 // 0 for TIME-WAIT and request sockets
	Timer   int    // idiag_timer: 3 = time-wait timer
	Expires uint32 // ms until the timer fires (for TIME-WAIT: until it ends)
	// V6Only: an IPv6 socket that does not accept IPv4 (IPV6_V6ONLY). The
	// kernel reports it for listening and unconnected sockets; ss prints the
	// unspecified address of the others as "*".
	V6Only bool
	// NetNS: the network namespace the socket was listed in (inode number),
	// 0 for the host's (sock_diag); set by the recorder for other namespaces,
	// read from /proc/<pid>/net.
	NetNS uint32
	// Traffic: a TCP socket's counters from tcp_info (HasTraffic; not for
	// time-wait and request sockets, nor from /proc/net).
	Traffic    Traffic
	HasTraffic bool
}

// Traffic is a TCP socket's byte and segment counters from struct tcp_info:
// bytes sent and acknowledged, bytes received (Linux 4.1+), segments sent
// and received (4.2+; pure ACKs and retransmits included).
type Traffic struct {
	BytesAcked, BytesReceived uint64
	SegsOut, SegsIn           uint32
}

const (
	sockDiagByFamily = 20
	reqLen           = 16 + 56 // nlmsghdr + inet_diag_req_v2
	msgLen           = 72      // inet_diag_msg without attributes
	attrSKV6Only     = 11      // INET_DIAG_SKV6ONLY: one byte
	attrInfo         = 2       // INET_DIAG_INFO: struct tcp_info
	extInfo          = 1 << (attrInfo - 1)
	allStates        = 0xffffffff
	tcpDiagGetSock   = 18 // TCPDIAG_GETSOCK: struct inet_diag_req, any family
	compatReqLen     = 16 + 60
	// struct tcp_info offsets (include/uapi/linux/tcp.h).
	infoBytesAcked    = 120
	infoBytesReceived = 128
	infoSegsOut       = 136
	infoSegsIn        = 140
)

var stateNames = map[int]string{
	1: "ESTAB", 2: "SYN-SENT", 3: "SYN-RECV", 4: "FIN-WAIT-1", 5: "FIN-WAIT-2", 6: "TIME-WAIT",
	7: "UNCONN", 8: "CLOSE-WAIT", 9: "LAST-ACK", 10: "LISTEN", 11: "CLOSING", 12: "SYN-RECV",
}

// StateName returns the state as `ss` prints it. UDP sockets in state 7
// (TCP_CLOSE) print as UNCONN, connected UDP sockets as ESTAB.
func StateName(state int) string {
	if s, ok := stateNames[state]; ok {
		return s
	}
	return fmt.Sprintf("UNKNOWN-%d", state)
}

// noUDPDiag: the kernel is built without CONFIG_INET_UDP_DIAG (Raspberry Pi
// OS). Remembered, as each request would make it look for the module again.
var noUDPDiag atomic.Bool

// UDPFromProc: Dump reads the UDP sockets from /proc/net/udp and udp6, the
// kernel having no inet_diag for them.
func UDPFromProc() bool { return noUDPDiag.Load() }

// Dump returns all TCP and UDP sockets, IPv4 and IPv6.
func Dump() ([]Socket, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	buf := make([]byte, 1<<16)
	var out []Socket
	seq := uint32(0)
	for _, proto := range []uint8{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
		if proto == unix.IPPROTO_UDP && noUDPDiag.Load() {
			break
		}
		for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
			seq++
			if err := unix.Sendto(fd, request(fam, proto, seq), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
				return nil, fmt.Errorf("netlink send: %w", err)
			}
			out, err = receive(fd, buf, seq, proto, out)
			if proto == unix.IPPROTO_UDP && errors.Is(err, unix.ENOENT) {
				noUDPDiag.Store(true)
				break
			}
			if err != nil {
				return nil, err
			}
		}
	}
	if noUDPDiag.Load() {
		udp, err := ReadProcNetProtos("/proc", false, true)
		if err != nil {
			return nil, err
		}
		out = append(out, udp...)
	}
	return out, nil
}

// request builds an inet_diag dump request for one family and protocol.
func request(family, proto uint8, seq uint32) []byte {
	b := make([]byte, reqLen)
	ne := binary.NativeEndian
	ne.PutUint32(b[0:], reqLen)
	ne.PutUint16(b[4:], sockDiagByFamily)
	ne.PutUint16(b[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	ne.PutUint32(b[8:], seq)
	b[16] = family
	b[17] = proto
	if proto == unix.IPPROTO_TCP {
		b[18] = extInfo // the traffic counters (nethogs)
	}
	ne.PutUint32(b[20:], allStates)
	return b
}

// trafficStates: the TCP states of a full socket that carries traffic
// (time-wait, listening and request sockets have no tcp_info).
const trafficStates = 1<<1 | 1<<2 | 1<<4 | 1<<5 | 1<<8 | 1<<9 | 1<<11

// DumpTraffic returns the TCP sockets of both families that can carry
// traffic, with their counters, in one walk of the kernel's connection
// table: the compatibility request TCPDIAG_GETSOCK lists every family at once,
// where SOCK_DIAG_BY_FAMILY walks the whole table once per family (the
// table's size, not the socket count, sets the cost: 10 ms on a 64 GB machine
// with a few sockets). It stops reading at deadline (a zero time: none) and
// then reports complete false with the sockets read so far.
func DumpTraffic(deadline time.Time, out []Socket) (_ []Socket, complete bool, err error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return out, false, fmt.Errorf("netlink socket: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return out, false, err
	}
	const seq = 1
	b := make([]byte, compatReqLen)
	ne := binary.NativeEndian
	ne.PutUint32(b[0:], compatReqLen)
	ne.PutUint16(b[4:], tcpDiagGetSock)
	ne.PutUint16(b[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	ne.PutUint32(b[8:], seq)
	// struct inet_diag_req: family (0: any), src_len, dst_len, ext, id (48
	// bytes), states, dbs.
	b[19] = extInfo
	ne.PutUint32(b[16+52:], trafficStates)
	if err := unix.Sendto(fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return out, false, fmt.Errorf("netlink send: %w", err)
	}
	if !deadline.IsZero() {
		tv := unix.NsecToTimeval(max(time.Until(deadline), time.Millisecond).Nanoseconds())
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			return out, false, err
		}
	}
	buf := make([]byte, 1<<16)
	for {
		if !deadline.IsZero() && time.Now().After(deadline) {
			return out, false, nil
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.EAGAIN) {
				return out, false, nil // the deadline passed while waiting
			}
			return out, false, fmt.Errorf("netlink recv: %w", err)
		}
		var done bool
		out, done, err = ParseMessages(buf[:n], seq, unix.IPPROTO_TCP, out)
		if err != nil || done {
			return out, err == nil, err
		}
	}
}

func receive(fd int, buf []byte, seq uint32, proto uint8, out []Socket) ([]Socket, error) {
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return out, fmt.Errorf("netlink recv: %w", err)
		}
		var done bool
		out, done, err = ParseMessages(buf[:n], seq, proto, out)
		if err != nil || done {
			return out, err
		}
	}
}

// ParseMessages parses one netlink datagram of inet_diag replies. It reports
// done when NLMSG_DONE is seen.
func ParseMessages(b []byte, seq uint32, proto uint8, out []Socket) ([]Socket, bool, error) {
	ne := binary.NativeEndian
	for len(b) >= 16 {
		l := int(ne.Uint32(b[0:]))
		typ := ne.Uint16(b[4:])
		if l < 16 || l > len(b) {
			return out, false, errors.New("netlink: truncated message")
		}
		if ne.Uint32(b[8:]) == seq {
			switch typ {
			case unix.NLMSG_DONE:
				// A dump that failed at once ends with the error here
				// (ENOENT: the kernel has no inet_diag for the protocol).
				if l >= 20 {
					if code := int32(ne.Uint32(b[16:])); code < 0 {
						return out, false, fmt.Errorf("netlink dump: %w", unix.Errno(-code))
					}
				}
				return out, true, nil
			case unix.NLMSG_ERROR:
				code := int32(ne.Uint32(b[16:]))
				if code == 0 {
					return out, true, nil
				}
				return out, false, fmt.Errorf("netlink: %w", unix.Errno(-code))
			case sockDiagByFamily, tcpDiagGetSock:
				if s, ok := parseDiagMsg(b[16:l], proto); ok {
					out = append(out, s)
				}
			}
		}
		b = b[(l+3)&^3:]
	}
	return out, false, nil
}

// parseDiagMsg decodes struct inet_diag_msg. Ports and addresses are in
// network byte order; the rest is host order.
func parseDiagMsg(m []byte, proto uint8) (Socket, bool) {
	if len(m) < msgLen {
		return Socket{}, false
	}
	ne := binary.NativeEndian
	s := Socket{State: int(m[1])}
	s.Proto = "tcp"
	if proto == unix.IPPROTO_UDP {
		s.Proto = "udp"
	}
	id := m[4:52]
	s.LPort = int(binary.BigEndian.Uint16(id[0:]))
	s.RPort = int(binary.BigEndian.Uint16(id[2:]))
	switch m[0] {
	case unix.AF_INET:
		s.Family = 4
		s.LAddr = netip.AddrFrom4([4]byte(id[4:8]))
		s.RAddr = netip.AddrFrom4([4]byte(id[20:24]))
	case unix.AF_INET6:
		s.Family = 6
		s.LAddr = netip.AddrFrom16([16]byte(id[4:20]))
		s.RAddr = netip.AddrFrom16([16]byte(id[20:36]))
	default:
		return Socket{}, false
	}
	s.IfIndex = ne.Uint32(id[36:])
	s.Timer = int(m[2])
	s.Expires = ne.Uint32(m[52:])
	s.RxQ = ne.Uint32(m[56:])
	s.TxQ = ne.Uint32(m[60:])
	s.UID = ne.Uint32(m[64:])
	s.Inode = uint64(ne.Uint32(m[68:]))
	// Attributes: struct nlattr {u16 len, u16 type}, padded to 4 bytes.
	for a := m[msgLen:]; len(a) >= 4; {
		l := int(ne.Uint16(a[0:]))
		if l < 4 || l > len(a) {
			break
		}
		switch ne.Uint16(a[2:]) {
		case attrSKV6Only:
			if l >= 5 {
				s.V6Only = a[4] != 0
			}
		case attrInfo:
			if v := a[4:l]; len(v) >= infoSegsIn+4 {
				s.Traffic = Traffic{BytesAcked: ne.Uint64(v[infoBytesAcked:]), BytesReceived: ne.Uint64(v[infoBytesReceived:]),
					SegsOut: ne.Uint32(v[infoSegsOut:]), SegsIn: ne.Uint32(v[infoSegsIn:])}
				s.HasTraffic = true
			}
		}
		a = a[min((l+3)&^3, len(a)):]
	}
	return s, true
}
