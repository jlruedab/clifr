#!/bin/bash
# bench/iplinkcheck.sh CLIFRD OUTDIR: interfaces of every type whose
# parameters clifr prints, with many settings, recorded by CLIFRD while the
# real ip prints them (root, in a throw-away or test VM: it adds interfaces
# named ck* and removes them). Compare with bench/iplinkcompare.py.
# Options an older ip or kernel does not have are skipped (setup.txt).
set -u
export LC_ALL=C PATH=$PATH:/usr/sbin:/sbin
clifrd=${1:?CLIFRD} out=${2:?OUTDIR}
mkdir "$out" || exit 1 # a new directory: nothing is ever deleted here
t() { ip "$@" >>"$out/setup.txt" 2>&1 || echo "SKIPPED: ip $*" >>"$out/setup.txt"; }
up() { for i in "$@"; do t link set "$i" up; done; }
clean() { for i in $(ls /sys/class/net | grep '^ck'); do ip link del "$i" 2>/dev/null; done; }
clean
for m in bridge bonding 8021q vxlan macvlan macvtap dummy veth tun; do modprobe $m 2>>"$out/setup.txt"; done

# dummies and veths to build on
for i in 0 1 2 3 4 5 6 7; do t link add ckd$i type dummy; done
for i in 0 1 2 3 4 5; do t link add ckva$i type veth peer name ckvb$i; done

# bridges: defaults; everything set; two joined with spanning tree (one's
# root is the other: bridge_id and designated_root differ)
t link add ckbr0 type bridge
t link add ckbr1 type bridge forward_delay 400 hello_time 100 max_age 600 ageing_time 12345 stp_state 1 priority 4096
t link add ckbr2 type bridge stp_state 1 priority 61440
t link set ckbr2 address 02:00:0a:00:0b:01
for o in "vlan_filtering 1" "vlan_default_pvid 7" "vlan_protocol 802.1ad" "vlan_stats_enabled 1" "vlan_stats_per_port 1" \
	"group_fwd_mask 0x4008" "group_address 01:80:c2:00:00:0e" "mcast_snooping 1" "mcast_router 2" "mcast_query_use_ifaddr 1" \
	"mcast_querier 1" "mcast_hash_max 2048" "mcast_last_member_count 3" "mcast_startup_query_count 4" \
	"mcast_last_member_interval 200" "mcast_membership_interval 30000" "mcast_querier_interval 20000" \
	"mcast_query_interval 10000" "mcast_query_response_interval 500" "mcast_startup_query_interval 2500" \
	"mcast_stats_enabled 1" "mcast_igmp_version 3" "mcast_mld_version 2" "nf_call_iptables 1" "nf_call_ip6tables 1" \
	"nf_call_arptables 1" "no_linklocal_learn 1" "mcast_vlan_snooping 1" "fdb_max_learned 500"; do
	t link set ckbr0 type bridge $o
done
t link set ckva0 master ckbr1; t link set ckvb0 master ckbr2
t link set ckd0 master ckbr0; t link set ckd1 master ckbr0
for o in "cost 77" "priority 9" "hairpin on" "guard on" "root_block on" "fastleave on" "learning off" "flood off" \
	"proxy_arp on" "proxy_arp_wifi on" "mcast_router 2" "mcast_flood off" "bcast_flood off" "mcast_to_unicast on" \
	"neigh_suppress on" "group_fwd_mask 0x400c" "vlan_tunnel on" "isolated on" "locked on" "mab on" "neigh_vlan_suppress on" \
	"backup_port ckd1" "backup_nhid 5"; do
	t link set ckd0 type bridge_slave $o
done

# bonds: one of each mode; LACP between two over veths; ARP and NS targets
n=0
for m in balance-rr active-backup balance-xor broadcast 802.3ad balance-tlb balance-alb; do
	t link add ckbond$n type bond mode $m; n=$((n + 1))
done
t link set ckbond0 type bond packets_per_slave 3 resend_igmp 5 min_links 1 all_slaves_active 1
t link set ckbond1 type bond fail_over_mac active
t link set ckbond1 type bond num_grat_arp 3 lp_interval 4
t link set ckd2 master ckbond1; t link set ckd3 master ckbond1
t link set ckbond1 type bond miimon 100 updelay 200 downdelay 300 peer_notify_delay 400
t link set ckbond1 type bond primary ckd3 primary_reselect better
t link set ckbond1 type bond active_slave ckd2
t link set ckd2 type bond_slave queue_id 3
t link set ckd3 type bond_slave prio -5
t link set ckbond2 type bond xmit_hash_policy layer3+4
t link add ckbond7 type bond mode active-backup arp_interval 250 arp_ip_target 10.9.0.1,10.9.0.2 arp_validate all arp_all_targets all
t link set ckbond7 type bond arp_missed_max 4
t link set ckbond7 type bond ns_ip6_target fd00::1,fd00::2
t link add ckbond8 type bond mode 802.3ad lacp_rate fast ad_select bandwidth miimon 100 xmit_hash_policy encap3+4 \
	ad_actor_sys_prio 100 ad_user_port_key 5 ad_actor_system 02:00:00:00:00:77
t link set ckbond4 type bond miimon 100 lacp_active on
t link set ckbond8 type bond coupled_control off
for i in 1 2; do
	t link set ckva$i master ckbond4; t link set ckvb$i master ckbond8
done

# VLANs, on a dummy and with every flag and map
t link add link ckd4 name ckvl1 type vlan id 100
t link add link ckd4 name ckvl2 type vlan protocol 802.1ad id 4094
t link add link ckd4 name ckvl3 type vlan id 5 reorder_hdr off ingress-qos-map 1:2 3:4 egress-qos-map 5:6 0:7
t link add link ckd4 name ckvl4 type vlan id 6 gvrp on loose_binding on
t link add link ckd4 name ckvl5 type vlan id 7 mvrp on
t link add link ckbr0 name ckvl6 type vlan id 8 bridge_binding on

# VXLANs
t addr add 10.9.0.5/24 dev ckd5; t addr add fd00:9::5/64 dev ckd5
t link add ckvx1 type vxlan id 10 remote 10.9.0.9 local 10.9.0.5 dev ckd5 dstport 4789
t link add ckvx2 type vxlan id 11 group 239.1.1.1 dev ckd5 ttl 7 tos 0x10 ageing 0 maxaddress 100 dstport 8472
t link add ckvx3 type vxlan id 12 remote fd00:9::9 local fd00:9::5 dstport 4790 flowlabel 0xbeef nolearning udp6zerocsumtx udp6zerocsumrx
t link add ckvx4 type vxlan id 13 group ff05::100 dev ckd5 dstport 4791 srcport 10000 20000 tos inherit ttl inherit
t link add ckvx5 type vxlan external dstport 4792
t link add ckvx6 type vxlan external vnifilter dstport 4793
t link add ckvx7 type vxlan id 14 proxy rsc l2miss l3miss noudpcsum remcsumtx remcsumrx dstport 4794 df set ageing 77 gbp
t link add ckvx8 type vxlan dstport 4795 external gpe
t link add ckvx9 type vxlan id 16 dstport 4796 remote 10.9.0.9 df inherit
t link set ckvx9 type vxlan nolocalbypass

# macvlans (a passthru or source one needs a parent of its own)
for m in private vepa bridge; do t link add link ckd5 name ckmv$m type macvlan mode $m; done
t link add link ckd6 name ckmvpass type macvlan mode passthru nopromisc
t link add link ckd7 name ckmvsrc type macvlan mode source
t link set ckmvsrc type macvlan macaddr add 02:00:00:00:00:01
t link set ckmvsrc type macvlan macaddr add 02:00:00:00:00:02
t link add link ckd7 name ckmvnodst type macvlan mode source nodst bcqueuelen 2000
t link set ckmvnodst type macvlan bclim 5
t link add link ckd5 name ckmvtap type macvtap mode bridge

# tun and tap, kept by the kernel without a program; an owner with a name and
# one without
t tuntap add name cktun1 mode tun
t tuntap add name cktap1 mode tap user nobody group adm multi_queue vnet_hdr pi
t tuntap add name cktap2 mode tap user 54321 group 54322

up $(ls /sys/class/net | grep '^ck')
sleep 35 # spanning tree and LACP settle
ip -V >"$out/version.txt"; uname -r >>"$out/version.txt"; cat /etc/os-release >>"$out/version.txt"
"$clifrd" --config /dev/null --data-dir "$out/rec" --protect-files=false --interval 5s --sys-interval 1s --flush-interval 10s --duration 22s >"$out/clifrd.txt" 2>&1 &
sleep 12
date +%s.%N >"$out/when.txt"
ip -d link >"$out/link.txt"
ip -s -s -d link >"$out/link-s.txt"
ip -d address >"$out/addr.txt"
ip -d link show dev ckbr0 >"$out/link-ckbr0.txt"
wait
clean
