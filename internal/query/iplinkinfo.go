// This file follows iproute2's ip/iplink_bridge.c, iplink_bridge_slave.c, iplink_bond.c, iplink_bond_slave.c,
// iplink_vlan.c, iplink_vxlan.c, iplink_macvlan.c, iptuntap.c and lib/bridge.c, lib/ll_proto.c (GPL-2.0-or-later), used under
// the GPL-3.0: see LICENSING.md and packaging/notices/iproute2.txt.

package query

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
)

// linkInfo prints what ip -d link shows of an interface's type (bridge, bond,
// vlan, vxlan, macvlan, macvtap, tun) or of its place in a bridge or bond, from
// the kernel's own attributes (IFLA_INFO_DATA, IFLA_INFO_SLAVE_DATA) as
// recorded. Attributes are printed in iproute2's order, not the kernel's.
// From 5.15.0 to 7.3.0: since says what an older release does not print.
type linkInfo struct {
	b       *strings.Builder
	a       nlAttrs
	name    func(index uint32) string // an interface's name by index
	release string                    // ToolStyle.IPRoute
}

// linkKinds are the types (and, as "..._slave", the places in one) whose
// parameters are printed.
var linkKinds = map[string]func(*linkInfo){
	"bridge": (*linkInfo).bridge, "bridge_slave": (*linkInfo).bridgeSlave, "bond": (*linkInfo).bond,
	"bond_slave": (*linkInfo).bondSlave, "vlan": (*linkInfo).vlan, "vxlan": (*linkInfo).vxlan,
	"macvlan": (*linkInfo).macvlan, "macvtap": (*linkInfo).macvlan, "tun": (*linkInfo).tun,
}

// KnownLinkKind: ip -d link prints kind's parameters, not its name only.
func KnownLinkKind(kind string) bool { return linkKinds[kind] != nil }

// printLinkInfo prints kind's parameters; nothing for a kind it does not know.
func printLinkInfo(b *strings.Builder, kind string, data []byte, release string, name func(uint32) string) {
	if f := linkKinds[kind]; f != nil && len(data) > 0 {
		f(&linkInfo{b: b, a: parseNLAttrs(data), name: name, release: release})
	}
}

// since: the style's iproute2 prints what release brought.
func (p *linkInfo) since(release string) bool { return ipSince(p.release, release) }

// ipSince: iproute2's release have ("" the newest) is want or later.
func ipSince(have, want string) bool {
	if have == "" {
		return true
	}
	var a, b, c, d int
	fmt.Sscanf(have, "%d.%d", &a, &b)
	fmt.Sscanf(want, "%d.%d", &c, &d)
	return a > c || a == c && b >= d
}

// nlAttr is one netlink attribute; nlAttrs keeps them in the kernel's order.
type nlAttr struct {
	typ  uint16
	data []byte
}

type nlAttrs []nlAttr

// parseNLAttrs splits a run of netlink attributes; a cut one ends it.
func parseNLAttrs(d []byte) nlAttrs {
	var out nlAttrs
	for len(d) >= 4 {
		n := int(binary.NativeEndian.Uint16(d))
		if n < 4 || n > len(d) {
			break
		}
		// The two top bits are NLA_F_NESTED and NLA_F_NET_BYTEORDER.
		out = append(out, nlAttr{binary.NativeEndian.Uint16(d[2:]) & 0x3fff, d[4:n]})
		d = d[min((n+3)&^3, len(d)):]
	}
	return out
}

// get is the first attribute of a type (as parse_rtattr keeps it) when it
// holds at least size bytes.
func (a nlAttrs) get(typ uint16, size int) ([]byte, bool) {
	for _, x := range a {
		if x.typ == typ {
			return x.data, len(x.data) >= size
		}
	}
	return nil, false
}

func (p *linkInfo) f(format string, args ...any) { fmt.Fprintf(p.b, format, args...) }

func (p *linkInfo) u8(typ uint16) (uint8, bool) {
	if d, ok := p.a.get(typ, 1); ok {
		return d[0], true
	}
	return 0, false
}

func (p *linkInfo) u16(typ uint16) (uint16, bool) {
	if d, ok := p.a.get(typ, 2); ok {
		return binary.NativeEndian.Uint16(d), true
	}
	return 0, false
}

func (p *linkInfo) u32(typ uint16) (uint32, bool) {
	if d, ok := p.a.get(typ, 4); ok {
		return binary.NativeEndian.Uint32(d), true
	}
	return 0, false
}

func (p *linkInfo) u64(typ uint16) (uint64, bool) {
	if d, ok := p.a.get(typ, 8); ok {
		return binary.NativeEndian.Uint64(d), true
	}
	return 0, false
}

// num8 to num64 print "name value " when the attribute is there.
func (p *linkInfo) num8(typ uint16, name string) {
	if v, ok := p.u8(typ); ok {
		p.f("%s %d ", name, v)
	}
}

func (p *linkInfo) num16(typ uint16, name string) {
	if v, ok := p.u16(typ); ok {
		p.f("%s %d ", name, v)
	}
}

func (p *linkInfo) num32(typ uint16, name string) {
	if v, ok := p.u32(typ); ok {
		p.f("%s %d ", name, v)
	}
}

func (p *linkInfo) num64(typ uint16, name string) {
	if v, ok := p.u64(typ); ok {
		p.f("%s %d ", name, v)
	}
}

func (p *linkInfo) onOff(typ uint16, name string) {
	if v, ok := p.u8(typ); ok {
		p.f("%s %s ", name, onOff(v != 0))
	}
}

func onOff(v bool) string {
	if v {
		return "on"
	}
	return "off"
}

// hex16 is C's %#x: no 0x before a zero.
func (p *linkInfo) hex16(typ uint16, name string) {
	if v, ok := p.u16(typ); ok {
		p.f("%s %s ", name, cHex(uint64(v)))
	}
}

func cHex(v uint64) string {
	if v == 0 {
		return "0"
	}
	return fmt.Sprintf("%#x", v)
}

// choice prints a value by its name in a table, "UNKNOWN" beyond it.
func (p *linkInfo) choice(v uint32, ok bool, name string, table ...string) {
	if !ok {
		return
	}
	s := "UNKNOWN"
	if int64(v) < int64(len(table)) {
		s = table[v]
	}
	p.f("%s %s ", name, s)
}

func (p *linkInfo) choice8(typ uint16, name string, table ...string) {
	v, ok := p.u8(typ)
	p.choice(uint32(v), ok, name, table...)
}

func (p *linkInfo) choice32(typ uint16, name string, table ...string) {
	v, ok := p.u32(typ)
	p.choice(v, ok, name, table...)
}

// timer prints a bridge timer, sent in USER_HZ ticks (1/100 s).
func (p *linkInfo) timer(typ uint16, name string) {
	if v, ok := p.u64(typ); ok {
		p.f("%s %4d.%.2d ", name, v/100, v%100)
	}
}

// bridgeID prints a bridge id: the priority, then the address as ether_ntoa
// writes it (no leading zeros).
func (p *linkInfo) bridgeID(typ uint16, name string) {
	if d, ok := p.a.get(typ, 8); ok {
		p.f("%s %.2x%.2x.%x:%x:%x:%x:%x:%x ", name, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7])
	}
}

func (p *linkInfo) mac(typ uint16, name string) {
	if d, ok := p.a.get(typ, 0); ok {
		p.f("%s %s ", name, llAddr(d, 1))
	}
}

// ethProtos are the protocol names of lib/ll_proto.c a VLAN can have.
var ethProtos = map[uint16]string{0x8100: "802.1Q", 0x88a8: "802.1ad"}

// ethProto names a big-endian EtherType.
func ethProto(d []byte) string {
	id := binary.BigEndian.Uint16(d)
	if s, ok := ethProtos[id]; ok {
		return s
	}
	return fmt.Sprintf("[%d]", id)
}

func (p *linkInfo) bridge() {
	p.num32(1, "forward_delay")
	p.num32(2, "hello_time")
	p.num32(3, "max_age")
	p.num32(4, "ageing_time")
	p.num32(5, "stp_state")
	if v, ok := p.u32(50); ok && p.since("7.3") {
		if v < 3 {
			p.f("stp_mode %s ", []string{"auto", "user", "kernel"}[v])
		} else {
			p.f("stp_mode (unknown) ")
		}
	}
	p.num16(6, "priority")
	p.num8(7, "vlan_filtering")
	if d, ok := p.a.get(8, 2); ok {
		p.f("vlan_protocol %s ", ethProto(d))
	}
	p.bridgeID(11, "bridge_id")
	if _, ok := p.a.get(10, 8); ok {
		// A bug until 6.5: the bridge's own id as the root's.
		if p.since("6.5") {
			p.bridgeID(10, "designated_root")
		} else {
			p.bridgeID(11, "designated_root")
		}
	}
	p.num16(12, "root_port")
	p.num32(13, "root_path_cost")
	p.num8(14, "topology_change")
	p.num8(15, "topology_change_detected")
	p.timer(16, "hello_timer")
	p.timer(17, "tcn_timer")
	p.timer(18, "topology_change_timer")
	p.timer(19, "gc_timer")
	if p.since("6.7") {
		p.num32(48, "fdb_n_learned")
		p.num32(49, "fdb_max_learned")
	}
	p.num16(39, "vlan_default_pvid")
	p.num8(41, "vlan_stats_enabled")
	p.num8(45, "vlan_stats_per_port")
	p.hex16(9, "group_fwd_mask")
	p.mac(20, "group_address")
	p.num8(23, "mcast_snooping")
	if d, ok := p.a.get(46, 8); ok && p.since("6.1") {
		val, mask := binary.NativeEndian.Uint32(d), binary.NativeEndian.Uint32(d[4:])
		for i, o := range []struct{ name, since string }{{"no_linklocal_learn", "6.1"}, {"mcast_vlan_snooping", "6.1"},
			{"mst_enabled", "6.11"}, {"mdb_offload_fail_notification", "6.17"}, {"fdb_local_vlan_0", "6.18"}} {
			if mask>>i&1 == 1 && p.since(o.since) {
				p.f("%s %d ", o.name, val>>i&1)
			}
		}
	}
	p.num8(22, "mcast_router")
	p.num8(24, "mcast_query_use_ifaddr")
	p.num8(25, "mcast_querier")
	if d, ok := p.a.get(47, 0); ok && p.since("6.14") {
		p.querier(d)
	}
	p.num32(26, "mcast_hash_elasticity")
	p.num32(27, "mcast_hash_max")
	p.num32(28, "mcast_last_member_count")
	p.num32(29, "mcast_startup_query_count")
	p.num64(30, "mcast_last_member_interval")
	p.num64(31, "mcast_membership_interval")
	p.num64(32, "mcast_querier_interval")
	p.num64(33, "mcast_query_interval")
	p.num64(34, "mcast_query_response_interval")
	p.num64(35, "mcast_startup_query_interval")
	p.num8(42, "mcast_stats_enabled")
	p.num8(43, "mcast_igmp_version")
	p.num8(44, "mcast_mld_version")
	p.num8(36, "nf_call_iptables")
	p.num8(37, "nf_call_ip6tables")
	p.num8(38, "nf_call_arptables")
}

// querier prints the multicast querier the bridge sees (IFLA_BR_MCAST_QUERIER_STATE).
func (p *linkInfo) querier(d []byte) {
	q := linkInfo{b: p.b, a: parseNLAttrs(d)}
	for _, v := range []struct {
		name string
		typ  uint16
		size int
	}{{"mcast_querier_ipv4", 1, 4}, {"mcast_querier_ipv6", 5, 16}} {
		if a, ok := q.a.get(v.typ, v.size); ok {
			q.f("%s_addr %s ", v.name, ipText(a[:v.size]))
		}
		q.num32(v.typ+1, v.name+"_port")
		if t, ok := q.u64(v.typ + 2); ok {
			q.f("%s_other_timer %s ", v.name, time64(int64(t)))
		}
	}
}

// time64 is iproute2's print_time64: nanoseconds with three digits.
func time64(ns int64) string {
	switch f := float64(ns); {
	case ns >= 1e9:
		return cG3(f/1e9) + "s"
	case ns >= 1e6:
		return cG3(f/1e6) + "ms"
	case ns >= 1e3:
		return cG3(f/1e3) + "us"
	}
	return fmt.Sprintf("%dns", ns)
}

// cG3 is C's %.3g (an exponent of at least two digits, as Go's).
func cG3(f float64) string { return fmt.Sprintf("%.3g", f) }

func ipText(b []byte) string {
	a, ok := netip.AddrFromSlice(b)
	if !ok {
		return "???"
	}
	return a.String()
}

func (p *linkInfo) bridgeSlave() {
	if v, ok := p.u8(1); ok {
		if states := []string{"disabled", "listening", "learning", "forwarding", "blocking"}; int(v) < len(states) {
			p.f("state %s ", states[v])
		} else {
			p.f("state (%d) ", v)
		}
	}
	p.num16(2, "priority")
	p.num32(3, "cost")
	p.onOff(4, "hairpin")
	p.onOff(5, "guard")
	p.onOff(6, "root_block")
	p.onOff(7, "fastleave")
	p.onOff(8, "learning")
	p.onOff(9, "flood")
	p.hex16(17, "port_id")
	p.hex16(18, "port_no")
	p.num16(15, "designated_port")
	p.num16(16, "designated_cost")
	p.bridgeID(14, "designated_bridge")
	p.bridgeID(13, "designated_root")
	p.timer(23, "hold_timer")
	p.timer(21, "message_age_timer")
	p.timer(22, "forward_delay_timer")
	p.num8(19, "topology_change_ack")
	p.num8(20, "config_pending")
	p.onOff(10, "proxy_arp")
	p.onOff(12, "proxy_arp_wifi")
	p.num8(25, "mcast_router")
	p.onOff(7, "mcast_fast_leave")
	p.onOff(27, "mcast_flood")
	if p.since("6.1") {
		p.onOff(30, "bcast_flood")
	}
	p.onOff(28, "mcast_to_unicast")
	p.onOff(32, "neigh_suppress")
	if p.since("6.4") {
		p.onOff(43, "neigh_vlan_suppress")
	}
	if p.since("7.3") {
		p.onOff(45, "neigh_forward_grat")
	}
	if v, ok := p.u16(31); ok {
		p.f("group_fwd_mask %s group_fwd_mask_str %s ", cHex(uint64(v)), fwdMask(v))
	}
	p.onOff(29, "vlan_tunnel")
	p.onOff(33, "isolated")
	if p.since("6.1") {
		p.onOff(39, "locked")
	}
	if p.since("6.2") {
		p.onOff(40, "mab")
	}
	if v, ok := p.u32(34); ok {
		p.f("backup_port %s ", p.name(v))
	}
	if p.since("6.6") {
		p.num32(44, "backup_nhid")
	}
}

// fwdMask names the bits of a port's group_fwd_mask.
func fwdMask(v uint16) string {
	var out []string
	for i := range 16 {
		if v>>i&1 == 1 {
			switch i {
			case 0:
				out = append(out, "stp")
			case 2:
				out = append(out, "lacp")
			case 14:
				out = append(out, "lldp")
			default:
				out = append(out, fmt.Sprintf("0x%x", 1<<i))
			}
		}
	}
	if len(out) == 0 {
		return "0x0"
	}
	return strings.Join(out, ",")
}

// iface prints an interface given by index, if it is set.
func (p *linkInfo) iface(typ uint16, name string) {
	if v, ok := p.u32(typ); ok && v != 0 {
		p.f("%s %s ", name, p.name(v))
	}
}

// targets prints a bond's ARP or NS targets: a nested list whose types are
// the slots, the first one 0.
func (p *linkInfo) targets(typ uint16, name string, size int) {
	d, ok := p.a.get(typ, 0)
	if !ok {
		return
	}
	var slot [16][]byte // BOND_MAX_ARP_TARGETS, BOND_MAX_NS_TARGETS
	for _, x := range parseNLAttrs(d) {
		if int(x.typ) < len(slot) && slot[x.typ] == nil && len(x.data) >= size {
			slot[x.typ] = x.data[:size]
		}
	}
	if slot[0] != nil {
		p.f("%s ", name)
	}
	for i, x := range slot {
		if x != nil {
			p.b.WriteString(ipText(x))
		}
		if i < len(slot)-1 && slot[i+1] != nil {
			p.b.WriteString(",")
		}
	}
	if slot[0] != nil {
		p.b.WriteString(" ")
	}
}

func (p *linkInfo) bond() {
	p.choice8(1, "mode", "balance-rr", "active-backup", "balance-xor", "broadcast", "802.3ad", "balance-tlb", "balance-alb")
	p.iface(2, "active_slave")
	p.num32(3, "miimon")
	p.num32(4, "updelay")
	p.num32(5, "downdelay")
	p.num32(28, "peer_notify_delay")
	p.num8(6, "use_carrier")
	p.num32(7, "arp_interval")
	if p.since("6.1") {
		p.num8(30, "arp_missed_max")
	}
	p.targets(8, "arp_ip_target", 4)
	if p.since("6.1") {
		p.targets(31, "ns_ip6_target", 16)
	}
	p.choice32(9, "arp_validate", "none", "active", "backup", "all", "filter", "filter_active", "filter_backup")
	p.choice32(10, "arp_all_targets", "any", "all")
	p.iface(11, "primary")
	p.choice8(12, "primary_reselect", "always", "better", "failure")
	p.choice8(13, "fail_over_mac", "none", "active", "follow")
	p.choice8(14, "xmit_hash_policy", "layer2", "layer3+4", "layer2+3", "encap2+3", "encap3+4", "vlan+srcmac")
	p.num32(15, "resend_igmp")
	p.num8(16, "num_grat_arp")
	p.num8(17, "all_slaves_active")
	if p.since("7.3") {
		p.onOff(34, "lacp_strict")
	}
	p.num32(18, "min_links")
	p.num32(19, "lp_interval")
	p.num32(20, "packets_per_slave")
	p.choice8(29, "lacp_active", "off", "on")
	p.choice8(21, "lacp_rate", "slow", "fast")
	if p.since("6.9") {
		p.onOff(32, "coupled_control")
	}
	sel := []string{"stable", "bandwidth", "count"}
	if p.since("6.18") {
		p.onOff(33, "broadcast_neighbor")
		sel = append(sel, "actor_port_prio")
	}
	p.choice8(22, "ad_select", sel...)
	if d, ok := p.a.get(23, 0); ok { // the active aggregator, in 802.3ad mode
		ad := linkInfo{b: p.b, a: parseNLAttrs(d)}
		ad.num16(1, "ad_aggregator")
		ad.num16(2, "ad_num_ports")
		ad.num16(3, "ad_actor_key")
		ad.num16(4, "ad_partner_key")
		if m, ok := ad.a.get(5, 6); ok {
			ad.f("ad_partner_mac %s ", llAddr(m[:6], 1))
		}
	}
	p.num16(24, "ad_actor_sys_prio")
	p.num16(25, "ad_user_port_key")
	p.mac(26, "ad_actor_system")
	p.num8(27, "tlb_dynamic_lb")
}

func (p *linkInfo) bondSlave() {
	// Beyond the tables iproute2 prints the number.
	state := func(typ uint16, name string, table ...string) {
		if v, ok := p.u8(typ); ok {
			if int(v) < len(table) {
				p.f("%s %s ", name, table[v])
			} else {
				p.f("%s %d ", name, v)
			}
		}
	}
	state(1, "state", "ACTIVE", "BACKUP")
	state(2, "mii_status", "UP", "GOING_DOWN", "DOWN", "GOING_BACK")
	if v, ok := p.u32(3); ok {
		p.f("link_failure_count %d ", int32(v))
	}
	p.mac(4, "perm_hwaddr")
	p.num16(5, "queue_id")
	if v, ok := p.u32(9); ok && p.since("6.1") {
		p.f("prio %d ", int32(v))
	}
	p.num16(6, "ad_aggregator_id")
	p.lacpState(7, "ad_actor_oper_port_state")
	p.lacpState(8, "ad_partner_oper_port_state")
	if p.since("7.3") {
		state(11, "churn_actor_state", "MONITOR", "CHURN", "NO_CHURN")
		state(12, "churn_partner_state", "MONITOR", "CHURN", "NO_CHURN")
	}
	if p.since("6.18") {
		p.num16(10, "actor_port_prio")
	}
}

func (p *linkInfo) lacpState(typ uint16, name string) {
	if v, ok := p.u8(typ); ok {
		p.f("%s %d %s_str <%s> ", name, v, name, bitNames(uint32(v), "active", "short_timeout", "aggregating", "in_sync", "collecting",
			"distributing", "defaulted", "expired"))
	}
}

// bitNames joins the names of v's bits from the lowest up; bits without a
// name as one hexadecimal number.
func bitNames(v uint32, names ...string) string {
	var out []string
	for i, n := range names {
		if v>>i&1 == 1 {
			out = append(out, n)
			v &^= 1 << i
		}
	}
	if v != 0 {
		out = append(out, fmt.Sprintf("%x", v))
	}
	return strings.Join(out, ",")
}

func (p *linkInfo) vlan() {
	proto, hasProto := p.a.get(5, 0)
	id, ok := p.u16(1)
	if !ok || hasProto && len(proto) < 2 {
		return
	}
	if hasProto {
		p.f("protocol %s ", ethProto(proto))
	} else {
		p.f("protocol 802.1q ")
	}
	p.f("id %d ", id)
	if _, ok := p.a.get(2, 0); ok {
		d, ok := p.a.get(2, 8)
		if !ok {
			return
		}
		v := binary.NativeEndian.Uint32(d)
		// iproute2 names MVRP (bit 3) before LOOSE_BINDING (bit 2).
		v = v&^0xc | v>>1&4 | v<<1&8
		p.f("<%s> ", bitNames(v, "REORDER_HDR", "GVRP", "MVRP", "LOOSE_BINDING", "BRIDGE_BINDING"))
	}
	p.qosMap(4, "ingress-qos-map")
	p.qosMap(3, "egress-qos-map")
}

func (p *linkInfo) qosMap(typ uint16, name string) {
	d, ok := p.a.get(typ, 0)
	if !ok {
		return
	}
	p.f("\n      %s { ", name)
	for _, m := range parseNLAttrs(d) {
		if len(m.data) >= 8 {
			p.f("%d:%d ", binary.NativeEndian.Uint32(m.data), binary.NativeEndian.Uint32(m.data[4:]))
		}
	}
	p.b.WriteString("} ")
}

func (p *linkInfo) vxlan() {
	old := !p.since("6.4") // other names and places for the flags
	set := func(typ uint16) bool { v, ok := p.u8(typ); return ok && v != 0 }
	flag := func(typ uint16, name string) {
		if set(typ) {
			p.b.WriteString(name)
		}
	}
	if old {
		flag(25, "external ")
		if p.since("6.1") {
			flag(30, "vnifilter") // without a space after it
		}
	}
	p.num32(1, "id")
	// addr prints the IPv4 attribute, or the IPv6 one when there is no IPv4.
	addr := func(v4, v6 uint16, name, multicast string) {
		d, ok := p.a.get(v4, 4)
		if ok {
			d = d[:4]
		} else if d, ok = p.a.get(v6, 16); ok {
			d = d[:16]
		}
		if !ok {
			return
		}
		a, _ := netip.AddrFromSlice(d)
		if a.IsUnspecified() {
			return
		}
		if a.IsMulticast() {
			name = multicast
		}
		p.f("%s %s ", name, a)
	}
	addr(2, 16, "remote", "group")
	addr(4, 17, "local", "local")
	p.iface(3, "dev")
	if d, ok := p.a.get(10, 4); ok {
		p.f("srcport %d %d ", binary.BigEndian.Uint16(d), binary.BigEndian.Uint16(d[2:]))
	}
	if d, ok := p.a.get(15, 2); ok {
		p.f("dstport %d ", binary.BigEndian.Uint16(d))
	}
	if old {
		if v, ok := p.u8(7); ok && v == 0 {
			p.b.WriteString("nolearning ")
		}
		flag(11, "proxy ")
		flag(12, "rsc ")
		flag(13, "l2miss ")
		flag(14, "l3miss ")
	}
	if v, ok := p.u8(6); ok && v != 0 {
		if v == 1 {
			p.b.WriteString("tos inherit ")
		} else {
			p.f("tos %#x ", v)
		}
	}
	if set(28) {
		p.b.WriteString("ttl inherit ")
	} else if v, ok := p.u8(5); ok {
		if v == 0 {
			p.b.WriteString("ttl auto ")
		} else {
			p.f("ttl %d ", v)
		}
	}
	switch v, _ := p.u8(29); v {
	case 1:
		p.b.WriteString("df set ")
	case 2:
		p.b.WriteString("df inherit ")
	}
	if d, ok := p.a.get(26, 4); ok {
		if v := binary.BigEndian.Uint32(d); v != 0 {
			p.f("flowlabel %#x ", v)
		}
	}
	if v, ok := p.u32(8); ok {
		if v == 0 {
			p.b.WriteString("ageing none ")
		} else {
			p.f("ageing %d ", v)
		}
	}
	if v, ok := p.u32(9); ok && v != 0 {
		p.f("maxaddr %d ", v)
	}
	has := func(typ uint16, name string) {
		if _, ok := p.a.get(typ, 0); ok {
			p.b.WriteString(name)
		}
	}
	if old {
		for _, o := range []struct {
			typ  uint16
			name string
		}{{18, "udpcsum"}, {19, "udp6zerocsumtx"}, {20, "udp6zerocsumrx"}} {
			if v, ok := p.u8(o.typ); ok {
				if v == 0 {
					p.b.WriteString("no")
				}
				p.b.WriteString(o.name + " ")
			}
		}
		flag(21, "remcsumtx ")
		flag(22, "remcsumrx ")
		has(23, "gbp ")
		has(27, "gpe ")
		return
	}
	if d, ok := p.a.get(33, 8); ok && p.since("6.14") {
		p.f("reserved_bits %s ", cHex(binary.BigEndian.Uint64(d)))
	}
	has(23, "gbp ")
	has(27, "gpe ")
	// Since 6.4 a flag is printed when it is not at its default (def).
	for _, o := range []struct {
		typ   uint16
		name  string
		def   bool
		since string
	}{{25, "external", false, ""}, {30, "vnifilter", false, ""}, {7, "learning", true, ""}, {11, "proxy", false, ""}, {12, "rsc", false, ""},
		{13, "l2miss", false, ""}, {14, "l3miss", false, ""}, {18, "udp_csum", true, ""}, {19, "udp_zero_csum6_tx", false, ""},
		{20, "udp_zero_csum6_rx", false, ""}, {21, "remcsum_tx", false, ""}, {22, "remcsum_rx", false, ""}, {31, "localbypass", true, "6.5"},
		{34, "mcroute", false, "6.17"}} {
		if v, ok := p.u8(o.typ); ok && (v != 0) != o.def && (o.since == "" || p.since(o.since)) {
			if v == 0 {
				p.b.WriteString("no")
			}
			p.b.WriteString(o.name + " ")
		}
	}
}

func (p *linkInfo) macvlan() {
	mode, ok := p.u32(1)
	if !ok {
		return
	}
	name, ok := map[uint32]string{1: "private", 2: "vepa", 4: "bridge", 8: "passthru", 16: "source"}[mode]
	if !ok {
		name = "unknown"
	}
	p.f("mode %s ", name)
	flags, _ := p.u16(2)
	if flags&1 != 0 {
		p.b.WriteString("nopromisc ")
	}
	if flags&2 != 0 {
		p.b.WriteString("nodst ")
	}
	p.num32(7, "bcqueuelen")
	p.num32(8, "usedbcqueuelen")
	if v, ok := p.u32(9); ok && p.since("6.4") {
		p.f("bclim %d ", int32(v))
	}
	n, ok := p.u32(6)
	if mode != 16 || !ok {
		return
	}
	p.f("remotes (%d) ", int32(n))
	d, _ := p.a.get(5, 0)
	for _, m := range parseNLAttrs(d) {
		if m.typ == 4 && len(m.data) >= 6 {
			p.f("%s ", llAddr(m.data[:6], 1))
		}
	}
}

// tun prints tun and tap interfaces (the kernel's kind is tun for both).
func (p *linkInfo) tun() {
	if v, ok := p.u8(3); ok {
		switch v {
		case 1:
			p.f("type tun ")
		case 2:
			p.f("type tap ")
		default:
			p.f("type UNKNOWN:%d ", v)
		}
	}
	p.onOff(4, "pi")
	p.onOff(5, "vnet_hdr")
	if v, _ := p.u8(7); v != 0 {
		p.f("multi_queue ")
		p.num32(8, "numqueues")
		p.num32(9, "numdisabled")
	}
	p.onOff(6, "persist")
	if v, ok := p.u32(1); ok {
		p.f("user %s ", UserName(int(v), false))
	}
	if v, ok := p.u32(2); ok {
		p.f("group %s ", GroupName(int(v)))
	}
}
