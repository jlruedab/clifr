// netstat -ie as net-tools prints it: ifconfig's format. This file follows
// net-tools' lib/interface.c (if_fetch, ife_print_long), lib/hw.c and the
// hardware types' print functions (lib/ether.c, loopback.c, tunnel.c, ...),
// from net-tools 2.10 and the 2018 snapshot Ubuntu 22.04 ships, and Ubuntu's
// Ubuntu_unit_conversion.patch (GPL; netstat.c GPL-2.0-or-later), used under
// the GPL-3.0: see LICENSING.md and packaging/notices/net-tools.txt.

package query

import (
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"clifr/internal/store"
)

// IfaceExt is what netstat -ie adds to an interface's line.
type IfaceExt struct {
	HWType     string       `json:"hw_type"` // net-tools' name: ether, loop, unspec...
	HWAddr     string       `json:"hw_addr,omitempty"`
	TxQueueLen int64        `json:"txqueuelen"` // -1: not known
	Inet       string       `json:"inet,omitempty"`
	Netmask    string       `json:"netmask,omitempty"`
	Broadcast  string       `json:"broadcast,omitempty"`
	Dest       string       `json:"destination,omitempty"`
	Inet6      []IfaceInet6 `json:"inet6,omitempty"`
	RxBytes    int64        `json:"rx_bytes"`
	RxFrame    int64        `json:"rx_frame"`
	TxBytes    int64        `json:"tx_bytes"`
	TxCarrier  int64        `json:"tx_carrier"`
	Collisions int64        `json:"collisions"`
	RxComp     int64        `json:"-"`
	TxComp     int64        `json:"-"`
	MapIRQ     int64        `json:"map_irq,omitempty"`
	MapBase    int64        `json:"map_base_addr,omitempty"`
	MapMem     int64        `json:"map_mem_start,omitempty"`
	MapMemEnd  int64        `json:"map_mem_end,omitempty"`
	MapDMA     int64        `json:"map_dma,omitempty"`

	hw *hwType
}

// IfaceInet6 is one line of /proc/net/if_inet6 for an interface.
type IfaceInet6 struct {
	Addr      string `json:"addr"`
	PrefixLen int    `json:"prefixlen"`
	Scope     int    `json:"scopeid"`
}

// hwType is net-tools' struct hwtype, as far as ife_print_long uses it.
type hwType struct {
	name, title string
	alen        int
	print       func(b []byte) string // nil: no address printed
	suppress0   bool                  // suppress_null_addr
}

// ARPHRD_* (linux/if_arp.h) of the types net-tools knows.
const (
	arphrdNetrom = 0
	arphrdEther  = 1
	arphrdAX25   = 3
	arphrdArcnet = 7
	arphrdDLCI   = 15
	arphrdEUI64  = 27
	arphrdIB     = 32
	arphrdSlip   = 256
	arphrdCSlip  = 257
	arphrdSlip6  = 258
	arphrdCSlip6 = 259
	arphrdAdapt  = 264
	arphrdRose   = 270
	arphrdX25    = 271
	arphrdPPP    = 512
	arphrdHDLC   = 513
	arphrdLAPB   = 516
	arphrdAsh    = 517
	arphrdTunnel = 768
	arphrdFRAD   = 770
	arphrdLoop   = 772
	arphrdFDDI   = 774
	arphrdSit    = 776
	arphrdHIPPI  = 780
	arphrdEconet = 782
	arphrdIrDA   = 783
)

func hexBytes(b []byte, n int, format, sep string) string {
	parts := make([]string, n)
	for i := range n {
		parts[i] = fmt.Sprintf(format, b[i])
	}
	return strings.Join(parts, sep)
}

func prAX25(b []byte) string { // AX25_print, NETROM_print
	var s []byte
	for i := range 6 {
		c := b[i] >> 1
		if c == ' ' {
			break
		}
		s = append(s, c)
	}
	if n := (b[6] & 0x1e) >> 1; n != 0 {
		return fmt.Sprintf("%s-%d", s, n)
	}
	return string(s)
}

var hwUnspec = &hwType{name: "unspec", title: "UNSPEC",
	print: func(b []byte) string { return hexBytes(b, 16, "%02X", "-") }} // sizeof(struct sockaddr)

// hwTypes is lib/hw.c's table (the types each build has: hwTypeOf).
var hwTypes = map[int]*hwType{
	arphrdLoop:   {name: "loop", title: "Local Loopback"},
	arphrdSlip:   {name: "slip", title: "Serial Line IP"},
	arphrdCSlip:  {name: "cslip", title: "VJ Serial Line IP"},
	arphrdSlip6:  {name: "slip6", title: "6-bit Serial Line IP"},
	arphrdCSlip6: {name: "cslip6", title: "VJ 6-bit Serial Line IP"},
	arphrdAdapt:  {name: "adaptive", title: "Adaptive Serial Line IP"},
	arphrdAsh:    {name: "ash", title: "Ash", alen: 64, suppress0: true, print: prAsh},
	arphrdEther: {name: "ether", title: "Ethernet", alen: 6,
		print: func(b []byte) string { return hexBytes(b, 6, "%02x", ":") }},
	arphrdAX25:   {name: "ax25", title: "AMPR AX.25", alen: 7, print: prAX25},
	arphrdNetrom: {name: "netrom", title: "AMPR NET/ROM", alen: 7, print: prAX25},
	arphrdRose:   {name: "rose", title: "AMPR ROSE", alen: 10, print: prRose},
	arphrdTunnel: {name: "tunnel", title: "IPIP Tunnel", print: func([]byte) string { return "" }},
	arphrdPPP:    {name: "ppp", title: "Point-to-Point Protocol"},
	arphrdHDLC:   {name: "hdlc", title: "(Cisco)-HDLC"},
	arphrdLAPB:   {name: "lapb", title: "LAPB"},
	arphrdArcnet: {name: "arcnet", title: "ARCnet", alen: 1,
		print: func(b []byte) string { return fmt.Sprintf("%02X", b[0]) }},
	arphrdDLCI: {name: "dlci", title: "Frame Relay DLCI", alen: 3,
		print: func(b []byte) string { return strconv.Itoa(int(int16(uint16(b[0]) | uint16(b[1])<<8))) }},
	arphrdFRAD: {name: "frad", title: "Frame Relay Access Device"},
	arphrdSit:  {name: "sit", title: "IPv6-in-IPv4"},
	arphrdFDDI: {name: "fddi", title: "Fiber Distributed Data Interface", alen: 6,
		print: func(b []byte) string { return hexBytes(b, 6, "%02X", "-") }},
	arphrdHIPPI: {name: "hippi", title: "HIPPI", alen: 6,
		print: func(b []byte) string { return hexBytes(b, 6, "%02X", ":") }},
	arphrdIrDA: {name: "irda", title: "IrLAP", alen: 2,
		print: func(b []byte) string { return fmt.Sprintf("%02x:%02x:%02x:%02x", b[3], b[2], b[1], b[0]) }},
	arphrdEconet: {name: "ec", title: "Econet"},
	arphrdX25:    {name: "x25", title: "generic X.25", alen: 16, print: prX25},
	arphrdIB: {name: "infiniband", title: "InfiniBand", alen: 20,
		print: func(b []byte) string { return hexBytes(b, 20, "%02X", ":") }},
	arphrdEUI64: {name: "eui64", title: "Generic EUI-64", alen: 8,
		print: func(b []byte) string { return hexBytes(b, 8, "%02X", ":") }},
}

// prAsh is pr_ash: the address bytes up to 0xc9 or 0xff, ":" separated.
func prAsh(b []byte) string {
	var parts []string
	for i := 0; i < 64 && i < len(b) && b[i] != 0xc9 && b[i] != 0xff; i++ {
		parts = append(parts, fmt.Sprintf("%02X", b[i]))
	}
	return strings.Join(parts, ":")
}

// prRose is ROSE_print: ten BCD digits.
func prRose(b []byte) string {
	var s strings.Builder
	for i := range 5 {
		fmt.Fprintf(&s, "%d%d", b[i]>>4, b[i]&0xf)
	}
	return s.String()
}

// prX25 is X25_print: the address as a string (cut at its NUL).
func prX25(b []byte) string {
	s, _, _ := strings.Cut(string(b[:16]), "\x00")
	return s
}

// hwTypeOf is get_hwntype for the recorded build: Ubuntu's leaves out
// InfiniBand (debian/config.h) and keeps Econet; upstream's configuration
// (RHEL) the other way round. Token Ring and STRIP are in neither.
func hwTypeOf(typ int, ubuntu bool) *hwType {
	// if_fetch keeps the type in a short: ARPHRD_NONE (0xfffe) is -2.
	h, ok := hwTypes[int(int16(uint16(typ)))]
	if !ok || typ == arphrdIB && ubuntu || typ == arphrdEconet && !ubuntu {
		return hwUnspec
	}
	return h
}

// IfaceExtend adds ifconfig's fields to netstat -i's lines at t: the IPv4
// address the SIOCGIFADDR ioctl answers for the name (the first address
// with that label), the IPv6 addresses from /proc/net/if_inet6 in its order
// (before schema 18: addrs' order, and inorder is false), the hardware
// address and type, txqueuelen, the device's resources (IFLA_MAP; mapped is
// false before schema 18) and the counters /proc/net/dev gives.
func IfaceExtend(db *store.DB, t int64, lines []IfaceLine, ubuntu bool) (inorder, mapped bool, err error) {
	addrs, _ := AddrsAt(db, t)
	v6, _, inorder, err := FileAt(db, "if_inet6", t)
	if err != nil {
		return false, false, err
	}
	mapped = true
	for i := range lines {
		l := &lines[i]
		k := l.link
		s := k.Stats
		e := &IfaceExt{TxQueueLen: k.TxQLen, hw: hwTypeOf(k.Type, ubuntu)}
		if k.MapIRQ < 0 {
			mapped = false
		} else {
			e.MapIRQ, e.MapBase, e.MapMem, e.MapMemEnd, e.MapDMA = k.MapIRQ, k.MapBaseAddr, k.MapMemStart, k.MapMemEnd, k.MapDMA
		}
		e.HWType = e.hw.name
		// SIOCGIFHWADDR: if_fetch copies 8 bytes of the address.
		hw := make([]byte, 32)
		copy(hw[:8], k.Address)
		if e.hw.print != nil && !(e.hw.suppress0 && allZero(hw[:e.hw.alen])) {
			e.HWAddr = e.hw.print(hw)
		}
		if l.Stats {
			e.RxBytes, e.TxBytes = s[stRxBytes], s[stTxBytes]
			e.RxFrame = s[stRxLength] + s[stRxOver] + s[stRxCRC] + s[stRxFrame]
			e.TxCarrier = s[stTxCarrier] + s[stTxAborted] + s[stTxWindow] + s[stTxHeartbeat]
			e.Collisions, e.RxComp, e.TxComp = s[stCollisions], s[stRxCompressed], s[stTxCompressed]
		}
		for _, a := range addrs {
			if a.Family != 2 || a.Index != k.Index || a.Label != l.Name {
				continue
			}
			local := a.Local
			if len(local) == 0 {
				local = a.Address
			}
			e.Inet = ipString(2, local)
			m := uint32(0xffffffff) << (32 - a.PrefixLen) // 0 for /0
			mask := netip.AddrFrom4([4]byte{byte(m >> 24), byte(m >> 16), byte(m >> 8), byte(m)})
			e.Netmask = mask.String()
			if l.Flags&iffBroadcast != 0 {
				e.Broadcast = "0.0.0.0"
				if len(a.Broadcast) > 0 {
					e.Broadcast = ipString(2, a.Broadcast)
				}
			}
			if l.Flags&iffPtP != 0 {
				e.Dest = ipString(2, a.Address)
			}
			break
		}
		if inorder {
			for _, line := range v6 {
				f := strings.Fields(line)
				if len(f) < 6 || f[5] != l.Name {
					continue
				}
				a, err := netip.ParseAddr(ipv6Colons(f[0]))
				if err != nil {
					continue
				}
				plen, _ := strconv.ParseInt(f[2], 16, 32)
				scope, _ := strconv.ParseInt(f[3], 16, 32)
				e.Inet6 = append(e.Inet6, IfaceInet6{Addr: inet6String(a), PrefixLen: int(plen), Scope: int(scope)})
			}
		} else {
			for _, a := range addrs {
				if a.Family != 10 || a.Index != k.Index || l.Name != k.Name {
					continue
				}
				b := a.Local
				if len(b) == 0 {
					b = a.Address
				}
				ip, ok := netip.AddrFromSlice(b)
				if !ok {
					continue
				}
				scope := map[int]int{254: 0x10, 253: 0x20, 200: 0x40}[a.Scope]
				e.Inet6 = append(e.Inet6, IfaceInet6{Addr: inet6String(ip), PrefixLen: a.PrefixLen, Scope: scope})
			}
		}
		l.IfaceExt = e
	}
	return inorder, mapped, nil
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// ipv6Colons puts the colons in if_inet6's 32 hex digits.
func ipv6Colons(h string) string {
	if len(h) != 32 {
		return h
	}
	var b strings.Builder
	for i := 0; i < 32; i += 4 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+4])
	}
	return b.String()
}

// inet6String is glibc's inet_ntop for IPv6: as Go's, but an address whose
// first 96 bits are zero (not :: or ::1) or ::ffff:0:0/96 ends in dotted
// IPv4.
func inet6String(a netip.Addr) string {
	b := a.As16()
	if allZero(b[:10]) {
		v4 := netip.AddrFrom4([4]byte(b[12:]))
		switch {
		case b[10] == 0xff && b[11] == 0xff:
			return "::ffff:" + v4.String()
		case b[10] == 0 && b[11] == 0 && (b[12] != 0 || b[13] != 0):
			return "::" + v4.String()
		}
	}
	return a.String()
}

// IfconfigUnits: the units of ife_print_long's byte counts.
const (
	UnitsIEC        = ""             // upstream: KiB .. EiB
	UnitsUbuntu     = "ubuntu"       // Ubuntu 24.04+: KB .. EB (Ubuntu_unit_conversion.patch)
	UnitsUbuntu2204 = "ubuntu-22.04" // the 2018 snapshot's patch: KB .. PB
)

// shortBytes is ife_print_long's "(%lu.%lu %s)" of a byte count.
func shortBytes(n int64, units string) string {
	v := uint64(n)
	short := v * 10
	ext := "B"
	type step struct {
		over, div uint64
		ext       string
	}
	var steps []step
	switch units {
	case UnitsUbuntu:
		if v > 1_000_000_000_000_000_000 {
			short, ext = v/1_000_000_000_000_000_000, "EB"
			break
		}
		steps = []step{{1e15, 1e15, "PB"}, {1e12, 1e12, "TB"}, {1e9, 1e9, "GB"}, {1e6, 1e6, "MB"}, {1e3, 1e3, "KB"}}
	case UnitsUbuntu2204:
		if v > 1e15 {
			if v > 9223372036854775807/10 {
				short = v / 1e15
			} else {
				short /= 1e15
			}
			ext = "PB"
			break
		}
		steps = []step{{1e12, 1e12, "TB"}, {1e9, 1e9, "GB"}, {1e6, 1e6, "MB"}, {1e3, 1e3, "KB"}}
	default:
		if v > 1<<60 {
			short, ext = v/115292150460684697, "EiB"
			break
		}
		steps = []step{{1 << 50, 1 << 50, "PiB"}, {1 << 40, 1 << 40, "TiB"}, {1 << 30, 1 << 30, "GiB"},
			{1 << 20, 1 << 20, "MiB"}, {1 << 10, 1 << 10, "KiB"}}
	}
	for _, s := range steps {
		if v > s.over {
			short, ext = short/s.div, s.ext
			break
		}
	}
	return fmt.Sprintf("%d.%d %s", short/10, short%10, ext)
}

// ifaceLongFlags is ife_print_long's "flags=N<...>" (the flags a short).
func ifaceLongFlags(f int64) string {
	var names []string
	for _, x := range []struct {
		bit  int64
		name string
	}{{iffUp, "UP"}, {iffBroadcast, "BROADCAST"}, {iffDebug, "DEBUG"}, {iffLoopback, "LOOPBACK"},
		{iffPtP, "POINTOPOINT"}, {iffNoTrailers, "NOTRAILERS"}, {iffRunning, "RUNNING"}, {iffNoARP, "NOARP"},
		{iffPromisc, "PROMISC"}, {iffAllMulti, "ALLMULTI"}, {iffSlave, "SLAVE"}, {iffMaster, "MASTER"},
		{iffMulticast, "MULTICAST"}, {iffDynamic, "DYNAMIC"}} {
		if f&x.bit != 0 {
			names = append(names, x.name)
		}
	}
	s := fmt.Sprintf("flags=%d", int16(uint16(f)))
	switch {
	case f == 0: // "<" then ">", the last character (not a ',') cut off
		return s + "<"
	case len(names) == 0: // "<" cut off
		return s
	}
	return s + "<" + strings.Join(names, ",") + ">"
}

// PrintNetstatIfaceLong prints netstat -ie (iface_info, ife_print_long).
// v314: net-tools after 2.10 (ToolStyle.NetTools314).
func PrintNetstatIfaceLong(w io.Writer, lines []IfaceLine, units string, v314 bool) {
	rxComp, txOvr := "RX compressed:", " "
	if v314 {
		rxComp, txOvr = "RX compressed ", "  "
	}
	io.WriteString(w, "Kernel Interface table\n")
	var b strings.Builder
	for _, l := range lines {
		e := l.IfaceExt
		b.Reset()
		fmt.Fprintf(&b, "%s: %s  mtu %d\n", l.Name, ifaceLongFlags(l.Flags), l.MTU)
		if e.Inet != "" {
			fmt.Fprintf(&b, "        inet %s  netmask %s", e.Inet, e.Netmask)
			if l.Flags&iffBroadcast != 0 {
				fmt.Fprintf(&b, "  broadcast %s", e.Broadcast)
			}
			if l.Flags&iffPtP != 0 {
				fmt.Fprintf(&b, "  destination %s", e.Dest)
			}
			b.WriteString("\n")
		}
		for _, a := range e.Inet6 {
			fmt.Fprintf(&b, "        inet6 %s  prefixlen %d  scopeid 0x%x", a.Addr, a.PrefixLen, a.Scope)
			scope := a.Scope
			var names []string
			if scope&0x80 != 0 { // IPV6_ADDR_COMPATv4
				names = append(names, "compat")
				scope -= 0x80
			}
			if scope == 0 {
				names = append(names, "global")
			}
			for _, x := range []struct {
				bit  int
				name string
			}{{0x20, "link"}, {0x40, "site"}, {0x10, "host"}} {
				if scope&x.bit != 0 {
					names = append(names, x.name)
				}
			}
			if len(names) > 0 {
				b.WriteString("<" + strings.Join(names, ",") + ">")
			}
			b.WriteString("\n")
		}
		if e.hw.print != nil && (e.HWAddr != "" || !e.hw.suppress0) {
			fmt.Fprintf(&b, "        %s %s", e.hw.name, e.HWAddr)
		} else {
			fmt.Fprintf(&b, "        %s", e.hw.name)
		}
		if e.TxQueueLen != -1 {
			fmt.Fprintf(&b, "  txqueuelen %d", e.TxQueueLen)
		}
		fmt.Fprintf(&b, "  (%s)\n", e.hw.title)
		if l.Stats {
			compress := e.hw == hwTypes[arphrdCSlip] || e.hw == hwTypes[arphrdCSlip6]
			fmt.Fprintf(&b, "        RX packets %d  bytes %d (%s)\n", l.RxOK, e.RxBytes, shortBytes(e.RxBytes, units))
			if compress {
				fmt.Fprintf(&b, "        %s%d\n", rxComp, e.RxComp)
			}
			fmt.Fprintf(&b, "        RX errors %d  dropped %d  overruns %d  frame %d\n", l.RxErr, l.RxDrp, l.RxOvr, e.RxFrame)
			fmt.Fprintf(&b, "        TX packets %d  bytes %d (%s)\n", l.TxOK, e.TxBytes, shortBytes(e.TxBytes, units))
			if compress {
				fmt.Fprintf(&b, "        TX compressed %d\n", e.TxComp)
			}
			fmt.Fprintf(&b, "        TX errors %d  dropped %d%soverruns %d  carrier %d  collisions %d\n",
				l.TxErr, l.TxDrp, txOvr, l.TxOvr, e.TxCarrier, e.Collisions)
		}
		if e.MapIRQ != 0 || e.MapMem != 0 || e.MapDMA != 0 || e.MapBase >= 0x100 {
			b.WriteString("        device ")
			if e.MapIRQ != 0 {
				fmt.Fprintf(&b, "interrupt %d  ", e.MapIRQ)
			}
			if e.MapBase >= 0x100 {
				fmt.Fprintf(&b, "base 0x%x  ", e.MapBase)
			}
			if e.MapMem != 0 {
				fmt.Fprintf(&b, "memory 0x%x-%x  ", uint64(e.MapMem), uint64(e.MapMemEnd))
			}
			if e.MapDMA != 0 {
				fmt.Fprintf(&b, "  dma 0x%x", e.MapDMA)
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
		io.WriteString(w, b.String())
	}
}
