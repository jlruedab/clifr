// /proc/net/packet as lsof names packet sockets. The names follow lsof's
// code (lib/dialects/linux/dsock.c: process_proc_sock's packet branch,
// socket_type_to_str and ethernet_proto_to_str; Copyright 1997 Purdue
// Research Foundation, written by Victor A. Abell; packaging/notices/lsof.txt),
// written anew in Go; the protocol numbers are the kernel's ETH_P_* values
// (include/uapi/linux/if_ether.h).

package procfs

import (
	"os"
	"strconv"
	"strings"
)

// packetProtos are lsof's names of the ethernet protocols, by ETH_P_ value
// (what lsof prints in the NODE column of a packet socket).
var packetProtos = map[uint64]string{
	0x0060: "LOOP",     // ETH_P_LOOP
	0x0200: "PUP",      // ETH_P_PUP
	0x0201: "PUPAT",    // ETH_P_PUPAT
	0x22f0: "TSN",      // ETH_P_TSN
	0x22eb: "ERSPAN2",  // ETH_P_ERSPAN2
	0x0800: "IP",       // ETH_P_IP
	0x0805: "X25",      // ETH_P_X25
	0x0806: "ARP",      // ETH_P_ARP
	0x08ff: "BPQ",      // ETH_P_BPQ
	0x0a00: "I3EPUP",   // ETH_P_IEEEPUP
	0x0a01: "I3EPUPA",  // ETH_P_IEEEPUPAT
	0x4305: "BATMAN",   // ETH_P_BATMAN
	0x6000: "DEC",      // ETH_P_DEC
	0x6001: "DNA_DL",   // ETH_P_DNA_DL
	0x6002: "DNA_RC",   // ETH_P_DNA_RC
	0x6003: "DNA_RT",   // ETH_P_DNA_RT
	0x6004: "LAT",      // ETH_P_LAT
	0x6005: "DIAG",     // ETH_P_DIAG
	0x6006: "CUST",     // ETH_P_CUST
	0x6007: "SCA",      // ETH_P_SCA
	0x6558: "TEB",      // ETH_P_TEB
	0x8035: "RARP",     // ETH_P_RARP
	0x809b: "ATALK",    // ETH_P_ATALK
	0x80f3: "AARP",     // ETH_P_AARP
	0x8100: "8021Q",    // ETH_P_8021Q
	0x88be: "ERSPAN",   // ETH_P_ERSPAN
	0x8137: "IPX",      // ETH_P_IPX
	0x86dd: "IPV6",     // ETH_P_IPV6
	0x8808: "PAUSE",    // ETH_P_PAUSE
	0x8809: "SLOW",     // ETH_P_SLOW
	0x883e: "WCCP",     // ETH_P_WCCP
	0x8847: "MPLS_UC",  // ETH_P_MPLS_UC
	0x8848: "MPLS_MC",  // ETH_P_MPLS_MC
	0x884c: "ATMMPOA",  // ETH_P_ATMMPOA
	0x8863: "PPP_DIS",  // ETH_P_PPP_DISC
	0x8864: "PPP_SES",  // ETH_P_PPP_SES
	0x886c: "LINKCTL",  // ETH_P_LINK_CTL
	0x8884: "ATMFATE",  // ETH_P_ATMFATE
	0x888e: "PAE",      // ETH_P_PAE
	0x88a2: "AOE",      // ETH_P_AOE
	0x88a8: "8021AD",   // ETH_P_8021AD
	0x88b5: "802_EX1",  // ETH_P_802_EX1
	0x88c7: "PREAUTH",  // ETH_P_PREAUTH
	0x88ca: "TIPC",     // ETH_P_TIPC
	0x88cc: "LLDP",     // ETH_P_LLDP
	0x88e3: "MRP",      // ETH_P_MRP
	0x88e5: "MACSEC",   // ETH_P_MACSEC
	0x88e7: "8021AH",   // ETH_P_8021AH
	0x88f5: "MVRP",     // ETH_P_MVRP
	0x88f7: "1588",     // ETH_P_1588
	0x88f8: "NCSI",     // ETH_P_NCSI
	0x88fb: "PRP",      // ETH_P_PRP
	0x8906: "FCOE",     // ETH_P_FCOE
	0x8915: "IBOE",     // ETH_P_IBOE
	0x890d: "TDLS",     // ETH_P_TDLS
	0x8914: "FIP",      // ETH_P_FIP
	0x8917: "802.21",   // ETH_P_80221
	0x892f: "HSR",      // ETH_P_HSR
	0x894f: "NSH",      // ETH_P_NSH
	0x9000: "LOOPBACK", // ETH_P_LOOPBACK
	0x9100: "QINQ1",    // ETH_P_QINQ1
	0x9200: "QINQ2",    // ETH_P_QINQ2
	0x9300: "QINQ3",    // ETH_P_QINQ3
	0xdada: "EDSA",     // ETH_P_EDSA
	0xdadb: "DSAD1Q",   // ETH_P_DSA_8021Q
	0xed3e: "IFE",      // ETH_P_IFE
	0xfbfb: "AF_IUCV",  // ETH_P_AF_IUCV
	0x0001: "802.3",    // ETH_P_802_3
	0x0002: "AX25",     // ETH_P_AX25
	0x0003: "ALL",      // ETH_P_ALL
	0x0004: "802.2",    // ETH_P_802_2
	0x0005: "SNAP",     // ETH_P_SNAP
	0x0006: "DDCMP",    // ETH_P_DDCMP
	0x0007: "WAN_PPP",  // ETH_P_WAN_PPP
	0x0008: "PPP MP",   // ETH_P_PPP_MP
	0x0009: "LCLTALK",  // ETH_P_LOCALTALK
	0x000c: "CAN",      // ETH_P_CAN
	0x000d: "CANFD",    // ETH_P_CANFD
	0x0010: "PPPTALK",  // ETH_P_PPPTALK
	0x0011: "802.2",    // ETH_P_TR_802_2
	0x0015: "MOBITEX",  // ETH_P_MOBITEX
	0x0016: "CONTROL",  // ETH_P_CONTROL
	0x0017: "IRDA",     // ETH_P_IRDA
	0x0018: "ECONET",   // ETH_P_ECONET
	0x0019: "HDLC",     // ETH_P_HDLC
	0x001a: "ARCNET",   // ETH_P_ARCNET
	0x001b: "DSA",      // ETH_P_DSA
	0x001c: "TRAILER",  // ETH_P_TRAILER
	0x00f5: "PHONET",   // ETH_P_PHONET
	0x00f6: "802154",   // ETH_P_IEEE802154
	0x00f7: "CAIF",     // ETH_P_CAIF
	0x00f8: "XDSA",     // ETH_P_XDSA
	0x00f9: "MAP",      // ETH_P_MAP
}

// packetTypes are the socket types lsof names (socket_type_to_str).
var packetTypes = map[int]string{1: "STREAM", 2: "DGRAM", 3: "RAW", 4: "RDM", 5: "SEQPACKET", 6: "DCCP", 10: "PACKET"}

// PacketName is lsof's NODE and NAME of a packet socket as one string,
// "PROTO type=SOCK_TYPE" (clifr lsof splits it at the first space): the
// protocol's name, else its number in decimal; "type=unknown" for a socket
// type lsof does not name.
func PacketName(sockType int, proto uint64) string {
	p, ok := packetProtos[proto]
	if !ok {
		p = strconv.FormatUint(proto, 10)
	}
	t, ok := packetTypes[sockType]
	if ok {
		t = "SOCK_" + t
	} else {
		t = "unknown"
	}
	return p + " type=" + t
}

// ReadNetPacket maps packet socket inodes to PacketName.
func (f FS) ReadNetPacket() (map[uint64]string, error) {
	b, err := os.ReadFile(f.path("net", "packet"))
	if err != nil {
		return nil, err
	}
	return ParseNetPacket(b), nil
}

// ParseNetPacket parses /proc/net/packet:
// "sk RefCnt Type Proto Iface R Rmem User Inode", Type decimal, Proto hex.
func ParseNetPacket(b []byte) map[uint64]string {
	out := map[uint64]string{}
	lines := strings.Split(string(b), "\n")
	for _, l := range lines[1:] {
		fs := strings.Fields(l)
		if len(fs) < 9 {
			continue
		}
		ino, err := strconv.ParseUint(fs[8], 10, 64)
		if err != nil {
			continue
		}
		ty, err1 := strconv.Atoi(fs[2])
		proto, err2 := strconv.ParseUint(fs[3], 16, 32)
		if err1 != nil || err2 != nil {
			continue
		}
		out[ino] = PacketName(ty, proto)
	}
	return out
}
