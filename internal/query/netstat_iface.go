// netstat -i as net-tools prints it. This file follows net-tools' netstat.c
// (iface_info), lib/interface.c (ife_print_short, the interface list) and
// lib/nstrcmp.c (the order of names), from net-tools 2.10 and the 2018
// snapshot Ubuntu 22.04 ships (GPL; netstat.c GPL-2.0-or-later), used under
// the GPL-3.0: see LICENSING.md and packaging/notices/net-tools.txt.

package query

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"clifr/internal/store"
)

// IfaceLine is one line of netstat -i: an interface, or an IPv4 address
// label of one ("eth0:1", listed by SIOCGIFCONF with no statistics).
type IfaceLine struct {
	Name    string `json:"iface"`
	MTU     int64  `json:"mtu"`
	Stats   bool   `json:"-"` // false for an alias label
	RxOK    int64  `json:"rx_ok"`
	RxErr   int64  `json:"rx_err"`
	RxDrp   int64  `json:"rx_drp"`
	RxOvr   int64  `json:"rx_ovr"`
	TxOK    int64  `json:"tx_ok"`
	TxErr   int64  `json:"tx_err"`
	TxDrp   int64  `json:"tx_drp"`
	TxOvr   int64  `json:"tx_ovr"`
	Flags   int64  `json:"-"`
	FlagStr string `json:"flg"`
	// With -e (IfaceExtend): ifconfig's lines.
	*IfaceExt
	// addRxErr: what net-tools after 2.10 adds to RX-ERR (the frame errors).
	addRxErr int64
	link     store.LinkRow // the interface's (an alias label's: its parent's)
}

// Interface flags (linux/if.h), as SIOCGIFFLAGS returns them (16 bits);
// iffUp, iffRunning and iffPtP are in iplink.go.
const (
	iffBroadcast   = 0x2
	iffDebug       = 0x4
	iffLoopback    = 0x8
	iffNoTrailers  = 0x20
	iffNoARP       = 0x80
	iffPromisc     = 0x100
	iffAllMulti    = 0x200
	iffMaster      = 0x400
	iffSlave       = 0x800
	iffMulticast   = 0x1000
	iffDynamic     = 0x8000
	ifaceFlagsMask = 0xffff
)

// NetstatIface returns netstat -i's lines at the system sample at or
// before t, and that sample's time: every interface of /proc/net/dev (the
// host's network namespace) with its statistics as /proc/net/dev gives them
// (RX-DRP is rx_dropped + rx_missed_errors), and each IPv4 address label
// that is not an interface's name; sorted by nstrcmp; without all, only
// those up (an alias label has its interface's flags and MTU, as the
// SIOCGIFFLAGS and SIOCGIFMTU ioctls answer for "eth0:1").
func NetstatIface(db *store.DB, t int64, all bool) ([]IfaceLine, int64, error) {
	links, ts, err := LinksAt(db, t)
	if err != nil {
		return nil, 0, err
	}
	byName := map[string]store.LinkRow{}
	var out []IfaceLine
	for _, l := range links {
		byName[l.Name] = l
		s := l.Stats
		out = append(out, IfaceLine{Name: l.Name, MTU: l.MTU, Stats: true, Flags: l.Flags & ifaceFlagsMask, link: l,
			RxOK: s[stRxPackets], RxErr: s[stRxErrors], RxDrp: s[stRxDropped] + s[stRxMissed], RxOvr: s[stRxFIFO],
			TxOK: s[stTxPackets], TxErr: s[stTxErrors], TxDrp: s[stTxDropped], TxOvr: s[stTxFIFO]})
	}
	addrs, err := AddrsAt(db, t)
	if err != nil {
		addrs = nil // addresses not recorded: no alias labels
	}
	for _, a := range addrs {
		if a.Family != 2 || a.Label == "" {
			continue
		}
		if _, ok := byName[a.Label]; ok {
			continue
		}
		parent, _, _ := strings.Cut(a.Label, ":")
		l, ok := byName[parent]
		if !ok {
			continue
		}
		byName[a.Label] = l
		out = append(out, IfaceLine{Name: a.Label, MTU: l.MTU, Flags: l.Flags & ifaceFlagsMask, link: l})
	}
	// if_cache_add keeps the list sorted by nstrcmp (an insertion from the
	// end); names nstrcmp finds equal are kept once.
	slices.SortStableFunc(out, func(a, b IfaceLine) int { return nstrcmp(a.Name, b.Name) })
	out = slices.CompactFunc(out, func(a, b IfaceLine) bool { return nstrcmp(a.Name, b.Name) == 0 })
	kept := out[:0]
	v314 := StyleAt(db, t).NetTools314
	for _, l := range out {
		if all || l.Flags&iffUp != 0 {
			l.FlagStr = ifaceFlags(l.Flags)
			if v314 {
				if s := l.link.Stats; l.Stats { // /proc/net/dev's frame column
					l.addRxErr = s[stRxLength] + s[stRxOver] + s[stRxCRC] + s[stRxFrame]
				}
				if l.Flags&iffPtP != 0 { // "p", no longer "P" as promiscuous
					l.FlagStr = ifaceFlags(l.Flags &^ iffPtP)
					i := strings.IndexAny(l.FlagStr+"s", "smRU")
					if l.Flags == iffPtP {
						l.FlagStr, i = "", 0
					}
					l.FlagStr = l.FlagStr[:i] + "p" + l.FlagStr[i:]
				}
			}
			kept = append(kept, l)
		}
	}
	return kept, ts, nil
}

// ifaceFlags is ife_print_short's flag letters.
func ifaceFlags(f int64) string {
	if f == 0 {
		return "[NO FLAGS]"
	}
	var b strings.Builder
	for _, x := range []struct {
		bit int64
		c   byte
	}{{iffAllMulti, 'A'}, {iffBroadcast, 'B'}, {iffDebug, 'D'}, {iffLoopback, 'L'}, {iffMulticast, 'M'},
		{iffDynamic, 'd'}, {iffPromisc, 'P'}, {iffNoTrailers, 'N'}, {iffNoARP, 'O'}, {iffPtP, 'P'},
		{iffSlave, 's'}, {iffMaster, 'm'}, {iffRunning, 'R'}, {iffUp, 'U'}} {
		if f&x.bit != 0 {
			b.WriteByte(x.c)
		}
	}
	return b.String()
}

// nstrcmp is net-tools' lib/nstrcmp.c: like strcmp, but a trailing number
// compares as a number (eth2 before eth10) and a ":N" alias suffix sorts
// after the bare name, by its number.
func nstrcmp(a, b string) int {
	a, aalias, ahas := cutAlias(a)
	b, balias, bhas := cutAlias(b)
	ai, bi := rindexNondigit(a), rindexNondigit(b)
	n := min(ai, bi)
	if r := strings.Compare(a[:n], b[:n]); r != 0 {
		return r
	}
	if ai != bi {
		if ai > bi {
			return 1
		}
		return -1
	}
	if r := cmpInt(atoi(a[ai:]), atoi(b[bi:])); r != 0 {
		return r
	}
	if r := strings.Compare(a, b); r != 0 {
		return r
	}
	av, bv := -1, -1
	if ahas {
		av = atoi(aalias)
	}
	if bhas {
		bv = atoi(balias)
	}
	if r := cmpInt(av, bv); r != 0 {
		return r
	}
	if ahas && bhas {
		return strings.Compare(aalias, balias)
	}
	return 0
}

// cutAlias splits a ":digits" suffix off (cutalias).
func cutAlias(s string) (string, string, bool) {
	digit := false
	for pos := len(s); pos > 0; pos-- {
		if s[pos-1] == ':' && digit {
			return s[:pos-1], s[pos:], true
		}
		if s[pos-1] < '0' || s[pos-1] > '9' {
			break
		}
		digit = true
	}
	return s, "", false
}

// rindexNondigit is where a name's trailing digits start (0: all digits).
func rindexNondigit(s string) int {
	for pos := len(s); pos > 0; pos-- {
		if s[pos-1] < '0' || s[pos-1] > '9' {
			return pos
		}
	}
	return 0
}

// atoi is C's atoi on a string of digits (0 for none).
func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

// PrintNetstatIface prints netstat -i (iface_info, ife_print_short); old:
// net-tools before 2018's 7beb19e, names cut to 8 columns.
func PrintNetstatIface(w io.Writer, lines []IfaceLine, old bool) {
	io.WriteString(w, "Kernel Interface table\n")
	name := "%-15.15s "
	if old {
		name = "%-8.8s "
		io.WriteString(w, "Iface      MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg\n")
	} else {
		io.WriteString(w, "Iface             MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg\n")
	}
	var b strings.Builder
	for _, l := range lines {
		b.Reset()
		fmt.Fprintf(&b, name, l.Name)
		fmt.Fprintf(&b, "%5d ", l.MTU)
		if l.Stats {
			fmt.Fprintf(&b, "%8d %6d %6d %-6d ", l.RxOK, l.RxErr+l.addRxErr, l.RxDrp, l.RxOvr)
			fmt.Fprintf(&b, "%8d %6d %6d %6d ", l.TxOK, l.TxErr, l.TxDrp, l.TxOvr)
		} else {
			fmt.Fprintf(&b, "%-56s", "     - no statistics available -")
		}
		b.WriteString(l.FlagStr)
		b.WriteString("\n")
		io.WriteString(w, b.String())
	}
}
