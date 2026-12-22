//go:build ignore

// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// Copyright (c) 2026 Jorge L. Rueda B.
//
// TCP connection events for clifrd.
//
// - sock:inet_sock_set_state: every TCP state change. SYN_SENT (connect)
//   and LISTEN happen in the owning process, which becomes the socket's
//   owner; the fd comes from the connect/listen syscall in progress.
// - inet_csk_accept (fexit, or kretprobe): the owner of an accepted
//   connection; the accept syscall's return gives its fd.
// - tcp_close (fentry, or kprobe): the application closed the socket; from
//   then on no process holds it (ss shows no users).
// - tcp_time_wait (fentry, or kprobe): the connection continues as a
//   time-wait socket (TIME_WAIT, or FIN_WAIT2 after an orphaned close) that
//   no state change reports; newstate carries which.
// - __inet_twsk_schedule with rearm (fentry, or kprobe; optional): a
//   time-wait socket's timer restarts: the peer's FIN came to a FIN_WAIT2
//   one, which now is TIME_WAIT (no tracepoint reports that), or a FIN was
//   retransmitted to a TIME_WAIT one.
// - tcp:tcp_retransmit_skb / tcp_send_reset / tcp_receive_reset and
//   counted per connection in the kernel and sent with the close.
// - tcp_send_active_reset (RST on abort or SO_LINGER 0, fentry or kprobe):
//   an event of its own, since the kernel sends it after TCP_CLOSE.
// - At TCP_CLOSE the connection's byte and segment counters (struct
//   tcp_sock, as tcp_info reports them) go with the close: the recorder
//   reads open connections' counters at every sample (nethogs), and this
//   gives the bytes since the last read of one that closed in between.
//
// Owners are kept in a hash map keyed by the sock pointer and deleted when
// the connection reaches TCP_CLOSE. Kernel structures are read through
// CO-RE, inet_sock_set_state's record too (its protocol is one byte in
// RHEL 8's 4.18, two upstream) and the reset/retransmit records; the
// syscall tracepoints' arguments at their fixed offsets (the same in RHEL 9,
// whose record header is 8 bytes longer).

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

// The kprobe argument macros read the kernel's struct pt_regs. Without
// vmlinux.h we declare the registers they use (CO-RE relocates them) and
// tell bpf_tracing.h to use the kernel's field names.
#if defined(__TARGET_ARCH_x86)
struct pt_regs {
	unsigned long di, si, dx, cx, r8, r9, ax, sp, bp, ip;
} __attribute__((preserve_access_index));
#elif defined(__TARGET_ARCH_arm64)
struct user_pt_regs {
	__u64 regs[31];
	__u64 sp;
	__u64 pc;
	__u64 pstate;
} __attribute__((preserve_access_index));
struct pt_regs {
	struct user_pt_regs user_regs;
} __attribute__((preserve_access_index));
#endif
#define __VMLINUX_H__
#include <bpf/bpf_tracing.h>

#define TCP_SYN_SENT 2
#define TCP_CLOSE 7
#define TCP_LISTEN 10
#define IPPROTO_TCP_ 6

// ---- kernel structures (CO-RE) ----

struct inode { unsigned long i_ino; } __attribute__((preserve_access_index));

struct in6_addr {
	union {
		__u8 u6_addr8[16];
	} in6_u;
} __attribute__((preserve_access_index));

// A network namespace's number (the inode of /proc/PID/ns/net).
struct ns_common { unsigned int inum; } __attribute__((preserve_access_index));
struct net { struct ns_common ns; } __attribute__((preserve_access_index));
typedef struct { struct net *net; } __attribute__((preserve_access_index)) possible_net_t;

// The addresses of a time-wait socket (its struct sock_common).
struct sock_common {
	union {
		struct {
			__u32 skc_daddr;
			__u32 skc_rcv_saddr;
		};
	};
	union {
		struct {
			__u16 skc_dport; // network order
			__u16 skc_num; // local port, host order
		};
	};
	unsigned short skc_family;
	volatile unsigned char skc_state;
	int skc_bound_dev_if; // SO_BINDTODEVICE, a VRF, a link-local IPv6 scope: ss prints "addr%if"
	unsigned char skc_ipv6only : 1;
	struct in6_addr skc_v6_daddr;
	struct in6_addr skc_v6_rcv_saddr;
	possible_net_t skc_net;
} __attribute__((preserve_access_index));

struct inet_timewait_sock {
	struct sock_common __tw_common;
	volatile unsigned char tw_substate;
} __attribute__((preserve_access_index));
struct file { struct inode *f_inode; } __attribute__((preserve_access_index));
struct socket { struct file *file; } __attribute__((preserve_access_index));
struct sock {
	struct sock_common __sk_common;
	struct socket *sk_socket;
	__u16 sk_protocol; // a bit-field before Linux 5.6 (and in RHEL 8): read with BPF_CORE_READ_BITFIELD_PROBED
} __attribute__((preserve_access_index));
// The counters tcp_info reports (bytes_acked and bytes_received since Linux
// 4.1, segs_in and segs_out since 4.2; RHEL 8's 4.18 has them all).
struct tcp_sock {
	__u64 bytes_received;
	__u32 segs_in;
	__u32 segs_out;
	__u64 bytes_acked;
} __attribute__((preserve_access_index));
struct sk_buff {
	char cb[48]; // struct tcp_skb_cb in TCP: seq first
} __attribute__((preserve_access_index));

struct inet_sock {
	__u32 inet_saddr;
	__u16 inet_sport; // network order
} __attribute__((preserve_access_index));

struct task_struct {
	int tgid;
	struct task_struct *group_leader;
} __attribute__((preserve_access_index));
struct task_struct___new { __u64 start_boottime; } __attribute__((preserve_access_index));
struct task_struct___old { __u64 real_start_time; } __attribute__((preserve_access_index));

// ---- tracepoint arguments (fixed layouts) ----

// The kernel's record of sock:inet_sock_set_state (CO-RE: offsets and the
// protocol's size come from the running kernel). Read with probe reads:
// the verifier does not let a program dereference a context pointer moved
// by a relocated offset.
struct trace_event_raw_inet_sock_set_state {
	const void *skaddr;
	int oldstate;
	int newstate;
	__u16 sport;
	__u16 dport;
	__u16 family;
	__u16 protocol; // __u8 in RHEL 8's 4.18
	__u8 saddr[4];
	__u8 daddr[4];
	__u8 saddr_v6[16];
	__u8 daddr_v6[16];
} __attribute__((preserve_access_index));

// The records of tcp_retransmit_skb, tcp_send_reset and tcp_receive_reset,
// through CO-RE: RHEL 9 adds a byte to every record's common header (all
// fields move by 8), and the record types are named after a shared class on
// older kernels and after the event on newer ones.
struct trace_event_raw_tcp_event_sk_skb {
	const void *skbaddr;
	const void *skaddr;
} __attribute__((preserve_access_index));
struct trace_event_raw_tcp_retransmit_skb {
	const void *skbaddr;
	const void *skaddr;
} __attribute__((preserve_access_index));
struct trace_event_raw_tcp_send_reset {
	const void *skbaddr;
	const void *skaddr;
} __attribute__((preserve_access_index));
struct trace_event_raw_tcp_event_sk {
	const void *skaddr;
} __attribute__((preserve_access_index));
struct trace_event_raw_tcp_receive_reset {
	const void *skaddr;
} __attribute__((preserve_access_index));

struct sys_enter_fd_args { // sys_enter_connect, sys_enter_listen
	__u64 common;
	__s32 nr;
	__u32 pad;
	__u64 fd;
};

struct sys_exit_args {
	__u64 common;
	__s32 nr;
	__u32 pad;
	__s64 ret;
};

// ---- events ----

enum kind { EV_STATE = 1, EV_ACCEPT = 2, EV_ACCEPT_FD = 3, EV_APP_CLOSE = 4, EV_TIME_WAIT = 5, EV_ACTIVE_RESET = 6,
	EV_TW_END = 7, EV_LATE_COUNT = 8, EV_LOCAL_PORT = 9, EV_TW_REARM = 10, EV_RETRANS = 11 };
#define NKINDS 12

struct owner {
	__u32 pid; // process (tgid); 0: unknown
	__s32 fd; // -1: unknown
	__u64 start_ns; // process start, ns since boot
	__u64 inode;
};

struct counters {
	__u32 retransmits;
	__u32 resets_sent;
	__u32 resets_received;
	__u32 pad;
};

#define FLAG_V6ONLY 1 // tcp_event.flags
#define FLAG_TLP 2 // EV_RETRANS: a tail loss probe (else a retransmit)
#define FLAG_TRAFFIC 4 // EV_STATE to TCP_CLOSE: traffic holds the connection's counters

// A TCP socket's traffic counters at its close (tcp_info's names).
struct traffic {
	__u64 bytes_acked; // sent and acknowledged (no retransmits)
	__u64 bytes_received;
	__u32 segs_out; // segments sent, pure ACKs and retransmits included
	__u32 segs_in;
};

struct tcp_event {
	__u32 kind;
	__s32 oldstate;
	__s32 newstate;
	__u16 family;
	__u16 sport;
	__u16 dport;
	__u16 flags; // FLAG_V6ONLY (EV_STATE to TCP_LISTEN), FLAG_TLP (EV_RETRANS), FLAG_TRAFFIC (EV_STATE to TCP_CLOSE)
	__u32 netns; // the socket's network namespace (inode number); 0: unknown
	__u64 mono_ns;
	__u64 sk;
	struct owner owner;
	struct counters counters; // EV_STATE to TCP_CLOSE only
	__u8 saddr[16];
	__u8 daddr[16];
	__s32 bound_dev_if; // the socket's bound device (ifindex in its namespace); 0: none
	__u32 seq; // EV_RETRANS: the segment's first sequence number (0: a TLP)
	struct traffic traffic; // EV_STATE to TCP_CLOSE only (FLAG_TRAFFIC)
};

// Keeps struct tcp_event in the BTF for bpf2go (it only lives on the stack).
const struct tcp_event *unused_tcp_event __attribute__((unused));

#ifdef USE_PERF
struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} events SEC(".maps");
#define OUTPUT(ctx, e) bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, e, sizeof(*e))
#else
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 8 << 20); // userspace may resize
} events SEC(".maps");
#define OUTPUT(ctx, e) bpf_ringbuf_output(&events, e, sizeof(*e), 0)
#endif

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 131072); // userspace may resize
	__type(key, __u64); // struct sock *
	__type(value, struct owner);
} owners SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 131072);
	__type(key, __u64);
	__type(value, struct counters);
} counters SEC(".maps");

// Resets sent without a socket (e.g. to a port nobody listens on).
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} nosock_resets SEC(".maps");

// fd of the connect/listen syscall in progress, per thread.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, __s32);
} syscall_fd SEC(".maps");

// The socket of a connect() in progress whose SYN_SENT event had no local
// port yet (the kernel picks it after setting SYN_SENT), per thread: its
// port is reported when the syscall returns (EV_LOCAL_PORT).
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, __u64);
} connecting SEC(".maps");

// Socket returned by inet_csk_accept, until the accept syscall returns its fd.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, __u64);
} accepting SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, NKINDS);
	__type(key, __u32);
	__type(value, __u64);
} drops SEC(".maps");

static __always_inline void send(void *ctx, struct tcp_event *e)
{
	// Every event has its socket (a time-wait one starts with the same
	// sock_common): connections are told apart by namespace, as the same
	// addresses exist in many (containers, pods). e->sk is read outside
	// BPF_CORE_READ: everything inside it gets a CO-RE relocation, and struct
	// tcp_event is not the kernel's.
	struct sock_common *skc = (void *)e->sk;
	if (skc) {
		e->netns = BPF_CORE_READ(skc, skc_net.net, ns.inum);
		e->bound_dev_if = BPF_CORE_READ(skc, skc_bound_dev_if);
	}
	if (OUTPUT(ctx, e) != 0) {
		__u32 k = e->kind;
		__u64 *n = bpf_map_lookup_elem(&drops, &k);
		if (n)
			__sync_fetch_and_add(n, 1);
	}
}

static __always_inline __u64 task_start(struct task_struct *t)
{
	struct task_struct___new *n = (void *)t;
	if (bpf_core_field_exists(n->start_boottime))
		return BPF_CORE_READ(n, start_boottime);
	struct task_struct___old *o = (void *)t;
	return BPF_CORE_READ(o, real_start_time);
}

static __always_inline void current_owner(struct owner *o)
{
	struct task_struct *t = (void *)bpf_get_current_task();
	o->pid = bpf_get_current_pid_tgid() >> 32;
	o->start_ns = task_start(BPF_CORE_READ(t, group_leader));
	o->fd = -1;
	o->inode = 0;
}

static __always_inline __u64 sock_inode(const void *sk)
{
	return BPF_CORE_READ((struct sock *)sk, sk_socket, file, f_inode, i_ino);
}

// The common end of a state change: its owner, the counters at TCP_CLOSE.
static __always_inline int state_event(void *ctx, struct tcp_event *e)
{
	if (e->newstate == TCP_SYN_SENT || e->newstate == TCP_LISTEN) {
		// connect() or listen(): we are in the owning process.
		struct owner o;
		current_owner(&o);
		__u32 tid = (__u32)bpf_get_current_pid_tgid();
		__s32 *fd = bpf_map_lookup_elem(&syscall_fd, &tid);
		if (fd)
			o.fd = *fd;
		o.inode = sock_inode((void *)e->sk);
		bpf_map_update_elem(&owners, &e->sk, &o, BPF_ANY);
		if (e->newstate == TCP_SYN_SENT && e->sport == 0)
			bpf_map_update_elem(&connecting, &tid, &e->sk, BPF_ANY);
	}
	if (e->newstate == TCP_LISTEN && e->family == 10 /* AF_INET6 */) {
		// IPV6_V6ONLY cannot change once the socket is bound. Without it
		// the socket also accepts IPv4, and ss prints its address as "*".
		struct sock *sk = (void *)e->sk;
		if (BPF_CORE_READ_BITFIELD_PROBED(sk, __sk_common.skc_ipv6only))
			e->flags |= FLAG_V6ONLY;
	}
	struct owner *o = bpf_map_lookup_elem(&owners, &e->sk);
	if (o)
		e->owner = *o;
	else
		e->owner.fd = -1;
	if (e->oldstate == TCP_CLOSE) // a new connection: no count of another before it
		bpf_map_delete_elem(&counters, &e->sk);
	if (e->newstate == TCP_CLOSE) {
		// The state change runs before the kernel frees the socket: its
		// counters are final (a FIN or RST after this carries no data).
		struct tcp_sock *tp = (void *)e->sk;
		e->traffic.bytes_acked = BPF_CORE_READ(tp, bytes_acked);
		e->traffic.bytes_received = BPF_CORE_READ(tp, bytes_received);
		e->traffic.segs_out = BPF_CORE_READ(tp, segs_out);
		e->traffic.segs_in = BPF_CORE_READ(tp, segs_in);
		e->flags |= FLAG_TRAFFIC;
		struct counters *c = bpf_map_lookup_elem(&counters, &e->sk);
		if (c) {
			e->counters = *c;
			bpf_map_delete_elem(&counters, &e->sk);
		}
		bpf_map_delete_elem(&owners, &e->sk);
	}
	send(ctx, e);
	return 0;
}

// State changes, preferred: the BTF tracepoint, with two programs.
//
// The kernel does not run a tracing program on a CPU where that program is
// already running: one that was interrupted, or preempted, when another
// socket changes state there. (A classic tracepoint program is skipped
// while any tracepoint or kprobe program runs.) A missed TCP_CLOSE would
// merge two connections. So the first program marks the CPU while it runs,
// and the second, a program of its own, reports the changes that find the
// mark: the ones the first could not see.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 2); // 0: the first program is running; 1: changes the second reported
	__type(key, __u32);
	__type(value, __u64);
} state_busy SEC(".maps");

// sock_addrs fills e's family, ports and addresses from sk: the values the
// classic state tracepoint reports.
static __always_inline void sock_addrs(struct tcp_event *e, struct sock *sk)
{
	struct inet_sock *inet = (void *)sk;
	e->family = BPF_CORE_READ(sk, __sk_common.skc_family);
	e->sport = __builtin_bswap16(BPF_CORE_READ(inet, inet_sport));
	e->dport = __builtin_bswap16(BPF_CORE_READ(sk, __sk_common.skc_dport));
	if (e->family == 2 /* AF_INET */) {
		__u32 s = BPF_CORE_READ(inet, inet_saddr);
		__u32 d = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		__builtin_memcpy(e->saddr, &s, 4);
		__builtin_memcpy(e->daddr, &d, 4);
	} else {
		BPF_CORE_READ_INTO(&e->saddr, sk, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
		BPF_CORE_READ_INTO(&e->daddr, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
	}
}

static __always_inline int state_btf(void *ctx, struct sock *sk, int oldstate, int newstate)
{
	if (BPF_CORE_READ_BITFIELD_PROBED(sk, sk_protocol) != IPPROTO_TCP_)
		return 0;
	struct tcp_event e = {};
	e.kind = EV_STATE;
	e.mono_ns = bpf_ktime_get_ns();
	e.sk = (__u64)sk;
	e.oldstate = oldstate;
	e.newstate = newstate;
	sock_addrs(&e, sk);
	return state_event(ctx, &e);
}

SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(handle_set_state_btf, struct sock *sk, int oldstate, int newstate)
{
	__u32 zero = 0;
	__u64 *busy = bpf_map_lookup_elem(&state_busy, &zero);
	if (busy)
		*busy = 1;
	state_btf(ctx, sk, oldstate, newstate);
	if (busy)
		*busy = 0;
	return 0;
}

SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(handle_set_state_btf2, struct sock *sk, int oldstate, int newstate)
{
	__u32 zero = 0, one = 1;
	__u64 *busy = bpf_map_lookup_elem(&state_busy, &zero);
	if (!busy || !*busy)
		return 0; // the first program reports this change
	__u64 *n = bpf_map_lookup_elem(&state_busy, &one);
	if (n)
		*n += 1;
	return state_btf(ctx, sk, oldstate, newstate);
}

// State changes, fallback: the classic tracepoint.
SEC("tracepoint/sock/inet_sock_set_state")
int handle_set_state(struct trace_event_raw_inet_sock_set_state *ctx)
{
	if (BPF_CORE_READ_BITFIELD_PROBED(ctx, protocol) != IPPROTO_TCP_)
		return 0;
	struct tcp_event e = {};
	e.kind = EV_STATE;
	e.mono_ns = bpf_ktime_get_ns();
	e.sk = (__u64)BPF_CORE_READ(ctx, skaddr);
	e.oldstate = BPF_CORE_READ(ctx, oldstate);
	e.newstate = BPF_CORE_READ(ctx, newstate);
	e.family = BPF_CORE_READ(ctx, family);
	e.sport = BPF_CORE_READ(ctx, sport);
	e.dport = BPF_CORE_READ(ctx, dport);
	if (e.family == 2 /* AF_INET */) {
		bpf_core_read(&e.saddr, 4, &ctx->saddr);
		bpf_core_read(&e.daddr, 4, &ctx->daddr);
	} else {
		bpf_core_read(&e.saddr, 16, &ctx->saddr_v6);
		bpf_core_read(&e.daddr, 16, &ctx->daddr_v6);
	}
	return state_event(ctx, &e);
}

static __always_inline int save_fd(struct sys_enter_fd_args *ctx)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	__s32 fd = (__s32)ctx->fd;
	bpf_map_update_elem(&syscall_fd, &tid, &fd, BPF_ANY);
	return 0;
}

static __always_inline int drop_fd(void)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	bpf_map_delete_elem(&syscall_fd, &tid);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int handle_enter_connect(struct sys_enter_fd_args *ctx) { return save_fd(ctx); }
// local_port reports the local port of this thread's connect in progress,
// once the kernel has picked it: when tcp_v4_connect or tcp_v6_connect
// returns (before a blocking connect waits for the handshake), or else when
// the syscall returns.
static __always_inline int local_port(void *ctx)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	__u64 *skp = bpf_map_lookup_elem(&connecting, &tid);
	if (!skp)
		return 0;
	struct tcp_event e = {};
	e.kind = EV_LOCAL_PORT;
	e.mono_ns = bpf_ktime_get_ns();
	e.sk = *skp;
	sock_addrs(&e, (struct sock *)*skp);
	if (e.sport == 0)
		return 0; // not yet (tcp_v6_connect calling tcp_v4_connect), or the connect failed
	bpf_map_delete_elem(&connecting, &tid);
	send(ctx, &e);
	return 0;
}

SEC("fexit/tcp_v4_connect")
int handle_connect4_fexit(void *ctx) { return local_port(ctx); }
SEC("fexit/tcp_v6_connect")
int handle_connect6_fexit(void *ctx) { return local_port(ctx); }
SEC("kretprobe/tcp_v4_connect")
int handle_connect_kret(void *ctx) { return local_port(ctx); }

SEC("tracepoint/syscalls/sys_exit_connect")
int handle_exit_connect(void *ctx)
{
	local_port(ctx);
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	bpf_map_delete_elem(&connecting, &tid);
	return drop_fd();
}
SEC("tracepoint/syscalls/sys_enter_listen")
int handle_enter_listen(struct sys_enter_fd_args *ctx) { return save_fd(ctx); }
SEC("tracepoint/syscalls/sys_exit_listen")
int handle_exit_listen(void *ctx) { return drop_fd(); }

static __always_inline int accepted(void *ctx, __u64 sk)
{
	if (!sk)
		return 0;
	struct tcp_event e = {};
	e.kind = EV_ACCEPT;
	e.mono_ns = bpf_ktime_get_ns();
	e.sk = sk;
	current_owner(&e.owner);
	bpf_map_update_elem(&owners, &sk, &e.owner, BPF_ANY);
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	bpf_map_update_elem(&accepting, &tid, &sk, BPF_ANY);
	send(ctx, &e);
	return 0;
}

// fexit: bpf_get_func_ret works whatever the argument list (it changed in 6.10).
SEC("fexit/inet_csk_accept")
int handle_accept_fexit(void *ctx)
{
	__u64 ret = 0;
	bpf_get_func_ret(ctx, &ret);
	return accepted(ctx, ret);
}

SEC("kretprobe/inet_csk_accept")
int BPF_KRETPROBE(handle_accept_kret, void *ret)
{
	return accepted(ctx, (__u64)ret);
}

// The accept syscall returned: the socket is now grafted to a file with an fd.
static __always_inline int accept_fd(struct sys_exit_args *ctx)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	__u64 *skp = bpf_map_lookup_elem(&accepting, &tid);
	if (!skp)
		return 0;
	__u64 sk = *skp;
	bpf_map_delete_elem(&accepting, &tid);
	if (ctx->ret < 0)
		return 0;
	struct owner *o = bpf_map_lookup_elem(&owners, &sk);
	if (!o)
		return 0;
	o->fd = ctx->ret;
	o->inode = sock_inode((void *)sk);
	struct tcp_event e = {};
	e.kind = EV_ACCEPT_FD;
	e.mono_ns = bpf_ktime_get_ns();
	e.sk = sk;
	e.owner = *o;
	send(ctx, &e);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_accept4")
int handle_exit_accept4(struct sys_exit_args *ctx) { return accept_fd(ctx); }
SEC("tracepoint/syscalls/sys_exit_accept")
int handle_exit_accept(struct sys_exit_args *ctx) { return accept_fd(ctx); }

static __always_inline int app_close(void *ctx, __u64 sk)
{
	struct tcp_event e = {};
	e.kind = EV_APP_CLOSE;
	e.mono_ns = bpf_ktime_get_ns();
	e.sk = sk;
	e.owner.fd = -1;
	send(ctx, &e);
	return 0;
}

SEC("fentry/tcp_close")
int BPF_PROG(handle_close_fentry, void *sk)
{
	return app_close(ctx, (__u64)sk);
}

SEC("kprobe/tcp_close")
int BPF_KPROBE(handle_close_kprobe, void *sk)
{
	return app_close(ctx, (__u64)sk);
}

static __always_inline int time_wait(void *ctx, __u64 sk, int state)
{
	struct tcp_event e = {};
	e.kind = EV_TIME_WAIT;
	e.mono_ns = bpf_ktime_get_ns();
	e.sk = sk;
	e.newstate = state;
	e.owner.fd = -1;
	send(ctx, &e);
	return 0;
}

SEC("fentry/tcp_time_wait")
int BPF_PROG(handle_tw_fentry, void *sk, int state)
{
	return time_wait(ctx, (__u64)sk, state);
}

SEC("kprobe/tcp_time_wait")
int BPF_KPROBE(handle_tw_kprobe, void *sk, int state)
{
	return time_wait(ctx, (__u64)sk, state);
}

// A time-wait socket goes away (its timer fired, or the addresses were
// reused). inet_twsk_kill is static: optional, the end is estimated without.
// Its addresses identify it (the sock it came from is gone).
static __always_inline int tw_event(void *ctx, struct inet_timewait_sock *tw, __u32 kind)
{
	struct tcp_event e = {};
	e.kind = kind;
	e.mono_ns = bpf_ktime_get_ns();
	e.sk = (__u64)tw;
	e.owner.fd = -1;
	if (kind == EV_TW_REARM)
		e.newstate = BPF_CORE_READ(tw, tw_substate);
	e.family = BPF_CORE_READ(tw, __tw_common.skc_family);
	e.sport = BPF_CORE_READ(tw, __tw_common.skc_num);
	e.dport = __builtin_bswap16(BPF_CORE_READ(tw, __tw_common.skc_dport));
	if (e.family == 2) {
		__u32 s = BPF_CORE_READ(tw, __tw_common.skc_rcv_saddr);
		__u32 d = BPF_CORE_READ(tw, __tw_common.skc_daddr);
		__builtin_memcpy(e.saddr, &s, 4);
		__builtin_memcpy(e.daddr, &d, 4);
	} else {
		BPF_CORE_READ_INTO(&e.saddr, tw, __tw_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
		BPF_CORE_READ_INTO(&e.daddr, tw, __tw_common.skc_v6_daddr.in6_u.u6_addr8);
	}
	send(ctx, &e);
	return 0;
}

SEC("fentry/inet_twsk_kill")
int BPF_PROG(handle_tw_end_fentry, struct inet_timewait_sock *tw)
{
	return tw_event(ctx, tw, EV_TW_END);
}

SEC("kprobe/inet_twsk_kill")
int BPF_KPROBE(handle_tw_end_kprobe, struct inet_timewait_sock *tw)
{
	return tw_event(ctx, tw, EV_TW_END);
}

// A time-wait socket's timer restarts (rearm; not its first start, from
// tcp_time_wait): tcp_timewait_state_process set TIME_WAIT when the peer's FIN
// came to a FIN_WAIT2 one (or a FIN came again to a TIME_WAIT one). Optional.
SEC("fentry/__inet_twsk_schedule")
int BPF_PROG(handle_tw_rearm_fentry, struct inet_timewait_sock *tw, int timeo, _Bool rearm)
{
	if (!rearm)
		return 0;
	return tw_event(ctx, tw, EV_TW_REARM);
}

SEC("kprobe/__inet_twsk_schedule")
int BPF_KPROBE(handle_tw_rearm_kprobe, struct inet_timewait_sock *tw, int timeo, _Bool rearm)
{
	if (!rearm)
		return 0;
	return tw_event(ctx, tw, EV_TW_REARM);
}

static __always_inline int active_reset(void *ctx, __u64 sk)
{
	struct tcp_event e = {};
	e.kind = EV_ACTIVE_RESET;
	e.mono_ns = bpf_ktime_get_ns();
	e.sk = sk;
	e.owner.fd = -1;
	send(ctx, &e);
	return 0;
}

SEC("fentry/tcp_send_active_reset")
int BPF_PROG(handle_active_reset_fentry, void *sk)
{
	return active_reset(ctx, (__u64)sk);
}

SEC("kprobe/tcp_send_active_reset")
int BPF_KPROBE(handle_active_reset_kprobe, void *sk)
{
	return active_reset(ctx, (__u64)sk);
}

static __always_inline void count(void *ctx, const void *skaddr, int field)
{
	__u64 sk = (__u64)skaddr;
	if (!sk) {
		__u32 zero = 0;
		__u64 *n = bpf_map_lookup_elem(&nosock_resets, &zero);
		if (n && field == 1)
			__sync_fetch_and_add(n, 1);
		return;
	}
	// After its TCP_CLOSE (whose event took the counters) a socket can
	// still send an RST, e.g. to a segment in flight after an abort. In the
	// map it would be counted for the next connection at this address:
	// report it on its own instead.
	if (BPF_CORE_READ((struct sock *)skaddr, __sk_common.skc_state) == TCP_CLOSE) {
		struct tcp_event e = {};
		e.kind = EV_LATE_COUNT;
		e.mono_ns = bpf_ktime_get_ns();
		e.sk = sk;
		e.owner.fd = -1;
		if (field == 0)
			e.counters.retransmits = 1;
		else if (field == 1)
			e.counters.resets_sent = 1;
		else
			e.counters.resets_received = 1;
		send(ctx, &e);
		return;
	}
	struct counters *c = bpf_map_lookup_elem(&counters, &sk);
	if (!c) {
		struct counters z = {};
		bpf_map_update_elem(&counters, &sk, &z, BPF_NOEXIST);
		c = bpf_map_lookup_elem(&counters, &sk);
		if (!c)
			return;
	}
	if (field == 0)
		__sync_fetch_and_add(&c->retransmits, 1);
	else if (field == 1)
		__sync_fetch_and_add(&c->resets_sent, 1);
	else
		__sync_fetch_and_add(&c->resets_received, 1);
}

// ---- retransmits and tail loss probes (tcpretrans) ----

// The cap on retransmit events (EV_RETRANS): at most limit a second, the rest
// only counted in shed (userspace sets limit; 0: no events). Not per CPU: a
// storm may sit on one. Races between CPUs at a second's change only move a
// few events across the limit.
struct retrans_cap {
	__u64 sec;
	__u64 n;
	__u64 limit;
	__u64 shed;
};
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct retrans_cap);
} retrans_cap SEC(".maps");

// retrans_event reports a retransmit (skb: the segment) or a tail loss probe
// (FLAG_TLP), as tcpretrans prints them: the socket's state and addresses,
// the current process (often none: a timer).
static __always_inline int retrans_event(void *ctx, struct sock *sk, const struct sk_buff *skb, __u16 flags)
{
	if (!sk)
		return 0;
	__u32 zero = 0;
	struct retrans_cap *c = bpf_map_lookup_elem(&retrans_cap, &zero);
	if (!c || c->limit == 0)
		return 0;
	__u64 sec = bpf_ktime_get_ns() / 1000000000;
	if (c->sec != sec) {
		c->sec = sec;
		c->n = 0;
	}
	__sync_fetch_and_add(&c->n, 1); // no fetch: RHEL 8's verifier lacks it
	if (c->n > c->limit) {
		__sync_fetch_and_add(&c->shed, 1);
		return 0;
	}
	struct tcp_event e = {};
	e.kind = EV_RETRANS;
	e.mono_ns = bpf_ktime_get_ns();
	e.sk = (__u64)sk;
	e.flags = flags;
	e.newstate = BPF_CORE_READ(sk, __sk_common.skc_state);
	e.owner.pid = bpf_get_current_pid_tgid() >> 32;
	e.owner.fd = -1;
	sock_addrs(&e, sk);
	if (skb)
		bpf_core_read(&e.seq, sizeof(e.seq), &skb->cb);
	send(ctx, &e);
	return 0;
}

// Read with probe reads: the verifier does not let a program dereference a
// context pointer moved by a relocated offset.
SEC("tracepoint/tcp/tcp_retransmit_skb")
int handle_retransmit(void *ctx)
{
	const void *sk;
	if (bpf_core_type_exists(struct trace_event_raw_tcp_retransmit_skb))
		sk = BPF_CORE_READ((struct trace_event_raw_tcp_retransmit_skb *)ctx, skaddr);
	else
		sk = BPF_CORE_READ((struct trace_event_raw_tcp_event_sk_skb *)ctx, skaddr);
	count(ctx, sk, 0);
	const void *skb;
	if (bpf_core_type_exists(struct trace_event_raw_tcp_retransmit_skb))
		skb = BPF_CORE_READ((struct trace_event_raw_tcp_retransmit_skb *)ctx, skbaddr);
	else
		skb = BPF_CORE_READ((struct trace_event_raw_tcp_event_sk_skb *)ctx, skbaddr);
	retrans_event(ctx, (struct sock *)sk, (const struct sk_buff *)skb, 0);
	return 0;
}

// Tail loss probes (tcpretrans -l), optional: fentry, else a kprobe.
SEC("fentry/tcp_send_loss_probe")
int BPF_PROG(handle_tlp_fentry, struct sock *sk)
{
	return retrans_event(ctx, sk, 0, FLAG_TLP);
}

SEC("kprobe/tcp_send_loss_probe")
int BPF_KPROBE(handle_tlp_kprobe, struct sock *sk)
{
	return retrans_event(ctx, sk, 0, FLAG_TLP);
}

SEC("tracepoint/tcp/tcp_send_reset")
int handle_send_reset(void *ctx)
{
	const void *sk, *skb;
	if (bpf_core_type_exists(struct trace_event_raw_tcp_send_reset)) {
		sk = BPF_CORE_READ((struct trace_event_raw_tcp_send_reset *)ctx, skaddr);
		skb = BPF_CORE_READ((struct trace_event_raw_tcp_send_reset *)ctx, skbaddr);
	} else {
		sk = BPF_CORE_READ((struct trace_event_raw_tcp_event_sk_skb *)ctx, skaddr);
		skb = BPF_CORE_READ((struct trace_event_raw_tcp_event_sk_skb *)ctx, skbaddr);
	}
	// Since Linux 6.10 tcp_send_active_reset fires this tracepoint too, with
	// no skb. EV_ACTIVE_RESET reports those; counting them here as well
	// would leave a count behind for the next socket at this address.
	if (sk && !skb)
		return 0;
	count(ctx, sk, 1);
	return 0;
}
SEC("tracepoint/tcp/tcp_receive_reset")
int handle_receive_reset(void *ctx)
{
	const void *sk;
	if (bpf_core_type_exists(struct trace_event_raw_tcp_receive_reset))
		sk = BPF_CORE_READ((struct trace_event_raw_tcp_receive_reset *)ctx, skaddr);
	else
		sk = BPF_CORE_READ((struct trace_event_raw_tcp_event_sk *)ctx, skaddr);
	count(ctx, sk, 2);
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
