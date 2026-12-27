// SPDX-License-Identifier: (MIT OR GPL-2.0)
//
// Kernel-side signal collection for healerd.
//
//   tracepoint/oom/mark_victim         -> OOM kills (reported at the victim's exit)
//   tracepoint/signal/signal_generate  -> crash signals (SEGV, ABRT, BUS, FPE, ILL, KILL)
//   tracepoint/sched/sched_process_exit-> exits of watched processes (filtered in kernel),
//                                         and every process that died from a fault signal
//   tracepoint/cgroup/cgroup_mkdir     -> names of new cgroups, for attribution
//   kprobe/tcp_retransmit_skb          -> TCP retransmits (IPv4 + IPv6), aggregated per destination
//
// Discrete events go through a ring buffer. Retransmits are high-volume, so
// they are counted in an LRU hash and user space polls the deltas.
//
// Discrete events carry the cgroup ID of the task they describe whenever the
// kernel context makes that reliable: process_exit runs in the exiting task,
// and real crash signals (faults, abort()) are raised by the crashing task
// itself. User space uses it to attribute the event to a systemd unit,
// container or Kubernetes pod.
//
// OOM kills: mark_victim runs in the task that hit the limit, not the victim,
// and only carries the victim's PID. Reading the victim's name and cgroup from
// /proc afterwards races with the kill. So mark_victim only records the PID
// (and sends EV_OOM_MARK, which user space keeps as a fallback), and the
// victim's own exit, which runs in its context, sends EV_OOM_KILL with its
// name and cgroup read in the kernel.
//
// Cgroup names: a service that crashes right after it starts lives in a cgroup
// that systemd creates for that start and removes moments after the crash, too
// fast for user space to look the ID up. So the kernel reports the path of
// every new cgroup as it is created; the ring buffer keeps it ahead of any
// event from a process inside it.

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define TASK_COMM_LEN 16
#define AF_INET 2
#define AF_INET6 10

enum event_kind {
	EV_OOM_KILL = 1,
	EV_CRASH_SIGNAL = 2,
	EV_PROCESS_EXIT = 3,
	EV_OOM_MARK = 4,
	EV_CGROUP_NEW = 5,
	EV_PROCESS_CRASH = 6,
};

struct event {
	__u64 ts_ns;
	__u32 kind;
	__u32 pid;
	__s32 sig;
	__s32 exit_code; // raw task->exit_code for EV_PROCESS_EXIT
	__u8 comm[TASK_COMM_LEN];
	__u64 cgroup_id; // cgroup v2 ID of the task, 0 if not known in kernel
	__u32 tid;       // OOM events: the thread mark_victim named
	__u32 pad;
};

// Shares its first two fields with struct event, so user space can tell them
// apart by kind.
struct cgroup_event {
	__u64 ts_ns;
	__u32 kind;
	__u32 len; // bytes in path, including the NUL
	__u64 cgroup_id;
	__u8 path[384];
};

struct comm_key {
	__u8 comm[TASK_COMM_LEN];
};

struct conn_key {
	__u32 family;    // AF_INET or AF_INET6
	__u8 daddr[16];  // network byte order; IPv4 uses the first 4 bytes
	__u16 dport;     // network byte order
	__u16 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1024 * 1024);
} events SEC(".maps");

// Crash signals have their own buffer. Any user can send themselves signals
// in a tight loop, and that must not push out OOM kills and real crashes,
// which cost a process each.
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 512 * 1024);
} signal_events SEC(".maps");

// Events lost because the ring buffer was full.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, 1);
} dropped SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct comm_key);
	__type(value, __u8);
	__uint(max_entries, 256);
} watched_comms SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct conn_key);
	__type(value, __u64);
	__uint(max_entries, 8192);
} retrans SEC(".maps");

// Threads chosen by the OOM killer that have not exited yet.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, __u32);
	__type(value, __u8);
	__uint(max_entries, 1024);
} oom_victims SEC(".maps");

// Only used through a ring buffer pointer; this keeps it in BTF for bpf2go.
const struct event *unused_event __attribute__((unused));
const struct cgroup_event *unused_cgroup_event __attribute__((unused));

// Tracepoint record layouts (stable ABI; see /sys/kernel/tracing/events/*/format).
struct tp_common {
	__u16 type;
	__u8 flags;
	__u8 preempt_count;
	__s32 pid;
};

struct tp_mark_victim {
	struct tp_common common;
	__s32 pid;
};

struct tp_signal_generate {
	struct tp_common common;
	__s32 sig;
	__s32 errno_;
	__s32 code;
	char comm[TASK_COMM_LEN];
	__s32 pid;
};

struct tp_cgroup {
	struct tp_common common;
	__s32 root; // hierarchy ID; 0 is the cgroup v2 hierarchy
	__s32 level;
	__u64 id;
	__u32 path_loc; // __data_loc: length << 16 | offset from the record
};

// Kernel structs read with CO-RE; offsets are relocated against the running
// kernel's BTF at load time, so no kernel headers are needed.
struct in6_addr___agent {
	__u8 u6_addr8[16];
};

struct sock_common {
	unsigned short skc_family;
	__u32 skc_daddr;
	__u16 skc_dport;
	struct in6_addr___agent skc_v6_daddr;
} __attribute__((preserve_access_index));

struct sock {
	struct sock_common __sk_common;
} __attribute__((preserve_access_index));

struct task_struct {
	int exit_code;
	char comm[TASK_COMM_LEN];
	struct task_struct *group_leader;
} __attribute__((preserve_access_index));

static __always_inline void count_drop(void)
{
	__u32 zero = 0;
	__u64 *n = bpf_map_lookup_elem(&dropped, &zero);

	if (n)
		(*n)++; // per-CPU slot
}

static __always_inline struct event *init_event(struct event *e, __u32 kind)
{
	if (!e) {
		count_drop();
		return NULL;
	}
	e->ts_ns = bpf_ktime_get_ns();
	e->kind = kind;
	e->pid = 0;
	e->sig = 0;
	e->exit_code = 0;
	e->cgroup_id = 0;
	e->tid = 0;
	e->pad = 0;
	__builtin_memset(e->comm, 0, sizeof(e->comm));
	return e;
}

static __always_inline struct event *reserve(__u32 kind)
{
	return init_event(bpf_ringbuf_reserve(&events, sizeof(struct event), 0), kind);
}

SEC("tracepoint/oom/mark_victim")
int handle_oom_victim(struct tp_mark_victim *ctx)
{
	__u32 pid = ctx->pid;
	__u8 one = 1;

	bpf_map_update_elem(&oom_victims, &pid, &one, BPF_ANY);
	struct event *e = reserve(EV_OOM_MARK);
	if (!e)
		return 0;
	e->pid = pid;
	e->tid = pid;
	e->sig = 9;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// Called from the exit of an OOM victim thread: report the kill with the
// process's name and cgroup, read in its own context.
static __always_inline void report_oom_exit(__u32 tgid, __u32 tid)
{
	struct event *e = reserve(EV_OOM_KILL);
	if (!e)
		return;
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct task_struct *leader = BPF_CORE_READ(task, group_leader);
	e->pid = tgid;
	e->tid = tid;
	e->sig = 9;
	e->cgroup_id = bpf_get_current_cgroup_id();
	// The process name, not the thread's (which may be "C2 CompilerThre").
	if (leader)
		BPF_CORE_READ_STR_INTO(&e->comm, leader, comm);
	else
		bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
}

static __always_inline int is_crash_signal(int sig)
{
	switch (sig) {
	case 4:  // SIGILL
	case 6:  // SIGABRT
	case 7:  // SIGBUS
	case 8:  // SIGFPE
	case 9:  // SIGKILL
	case 11: // SIGSEGV
		return 1;
	}
	return 0;
}

SEC("tracepoint/signal/signal_generate")
int handle_signal_generate(struct tp_signal_generate *ctx)
{
	int sig = ctx->sig;
	if (!is_crash_signal(sig))
		return 0;

	struct event *e = init_event(bpf_ringbuf_reserve(&signal_events, sizeof(*e), 0), EV_CRASH_SIGNAL);
	if (!e)
		return 0;
	e->pid = ctx->pid;
	e->sig = sig;
	bpf_probe_read_kernel(e->comm, sizeof(e->comm), ctx->comm);
	// Self-inflicted (segfault, abort, bus error): current is the victim.
	if ((__u32)bpf_get_current_pid_tgid() == (__u32)ctx->pid)
		e->cgroup_id = bpf_get_current_cgroup_id();
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// Signals whose default action is to dump core: the process itself is broken.
// SIGKILL is not one of them; somebody else decided that.
static __always_inline int is_fault_signal(int sig)
{
	switch (sig) {
	case 4:  // SIGILL
	case 5:  // SIGTRAP
	case 6:  // SIGABRT
	case 7:  // SIGBUS
	case 8:  // SIGFPE
	case 11: // SIGSEGV
	case 31: // SIGSYS
		return 1;
	}
	return 0;
}

static __always_inline void fill_cgroup(struct tp_cgroup *ctx, struct cgroup_event *e)
{
	long n;

	if (!e) {
		count_drop();
		return;
	}
	e->ts_ns = bpf_ktime_get_ns();
	e->kind = EV_CGROUP_NEW;
	e->cgroup_id = ctx->id;
	n = bpf_probe_read_kernel_str(e->path, sizeof(e->path), (void *)ctx + (ctx->path_loc & 0xffff));
	e->len = n > 0 ? n : 0;
	bpf_ringbuf_submit(e, 0);
}

SEC("tracepoint/cgroup/cgroup_mkdir")
int handle_cgroup_mkdir(struct tp_cgroup *ctx)
{
	if (ctx->root != 0)
		return 0;
	// To both buffers: in each, the name has to come before the events.
	fill_cgroup(ctx, bpf_ringbuf_reserve(&events, sizeof(struct cgroup_event), 0));
	fill_cgroup(ctx, bpf_ringbuf_reserve(&signal_events, sizeof(struct cgroup_event), 0));
	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int handle_process_exit(void *ctx)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u32 tgid = id >> 32;
	__u32 tid = (__u32)id;
	struct comm_key key = {};

	if (bpf_map_lookup_elem(&oom_victims, &tid)) {
		bpf_map_delete_elem(&oom_victims, &tid);
		report_oom_exit(tgid, tid);
	}

	if (tgid != tid)
		return 0; // a thread, not the whole process

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	int code = BPF_CORE_READ(task, exit_code);
	struct event *e;

	bpf_get_current_comm(key.comm, sizeof(key.comm));
	if (is_fault_signal(code & 0x7f)) {
		e = reserve(EV_PROCESS_CRASH);
		if (e) {
			e->pid = tgid;
			e->sig = code & 0x7f;
			e->exit_code = code;
			e->cgroup_id = bpf_get_current_cgroup_id();
			__builtin_memcpy(e->comm, key.comm, sizeof(e->comm));
			bpf_ringbuf_submit(e, 0);
		}
	}

	if (!bpf_map_lookup_elem(&watched_comms, &key))
		return 0;

	e = reserve(EV_PROCESS_EXIT);
	if (!e)
		return 0;
	e->pid = tgid;
	e->exit_code = code;
	e->cgroup_id = bpf_get_current_cgroup_id();
	__builtin_memcpy(e->comm, key.comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kprobe/tcp_retransmit_skb")
int BPF_KPROBE(handle_retransmit, struct sock *sk)
{
	struct conn_key key = {};
	__u64 one = 1, *val;
	unsigned short family;

	if (!sk)
		return 0;
	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family == AF_INET) {
		__u32 daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		__builtin_memcpy(key.daddr, &daddr, sizeof(daddr));
	} else if (family == AF_INET6) {
		// The field is absent on kernels built without IPv6; the
		// destination is then reported as [::].
		if (bpf_core_field_exists(sk->__sk_common.skc_v6_daddr))
			BPF_CORE_READ_INTO(&key.daddr, sk, __sk_common.skc_v6_daddr);
	} else {
		return 0;
	}
	key.family = family;
	key.dport = BPF_CORE_READ(sk, __sk_common.skc_dport);

	val = bpf_map_lookup_elem(&retrans, &key);
	if (val)
		__sync_fetch_and_add(val, 1);
	else
		bpf_map_update_elem(&retrans, &key, &one, BPF_NOEXIST);
	return 0;
}

char _license[] SEC("license") = "Dual MIT/GPL";
