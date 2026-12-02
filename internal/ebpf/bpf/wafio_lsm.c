// SPDX-License-Identifier: GPL-2.0
/* wafio_lsm.c: BPF-LSM denial for Kill policies.
 *
 * The trace object kills a process when a Kill policy matches, but the signal
 * lands after the syscall has run: the file is already opened or unlinked, the
 * SYN already sent. These hooks run inside the syscall, before the operation,
 * and fail it with -EPERM. The kill itself still comes from the trace object or
 * the agent; this object only denies.
 *
 * A hook denies when
 *   - the calling process already has SIGKILL pending (the trace object's
 *     kernel rule signalled it at syscall entry), or
 *   - a Kill policy the agent compiled into wafio_lsm_slots matches: process
 *     name, resolved path prefix, uid, destination IPv4 and port. The agent
 *     compiles only what is certain to match the same operation in userspace,
 *     and only while the trace configuration exports that event (a dropped
 *     event is never killed).
 * PID 1, the agent and the processes in trace_protected_tgids are never
 * denied; kernel threads and user-mode helpers (no mm) are never matched by a
 * policy, since they make no traced syscall. trace_protected_tgids and
 * trace_config_map are the trace object's maps, shared at load.
 *
 * Hooks: bprm_check_security (exec), file_open, socket_connect,
 * socket_sendmsg (addressed sends), kernel_read_file and kernel_load_data
 * (module loads), bpf. Each program is optional: the agent drops one the kernel
 * refuses (bpf_d_path needs 5.11 in LSM hooks) and keeps the others. The
 * kernel calls them only when bpf is in its LSM list (boot parameter lsm=). */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define LSM_SLOTS     64
#define LSM_PATH_LEN  256
#define LSM_NAME_LEN  64
#define LSM_COMM_LEN  16
#define LSM_PORTS     8

#define LSM_HOOK_EXEC        0
#define LSM_HOOK_OPEN        1
#define LSM_HOOK_CONNECT     2
#define LSM_HOOK_SEND        3
#define LSM_HOOK_MODULE_FILE 4 /* finit_module */
#define LSM_HOOK_MODULE_DATA 5 /* init_module */
#define LSM_HOOK_BPF         6
#define LSM_HOOKS            7

/* Per hook: the trace event whose export a policy match needs, and the lowest
 * severity the trace object gives it (lsmEventHooks in lsm_policy.go). */
static const __u32 lsm_hook_event[LSM_HOOKS] = { 1, 3, 4, 28, 18, 27, 29 };
static const __u32 lsm_hook_floor[LSM_HOOKS] = { 0, 0, 0, 0, 4, 4, 0 };

#define LSM_NEED_UID  (1U << 0)
#define LSM_NEED_IP   (1U << 1)
#define LSM_NEED_PORT (1U << 2)

#define LSM_STAT_POLICY  0 /* denied by a compiled Kill policy */
#define LSM_STAT_PENDING 1 /* denied because SIGKILL was pending */
#define LSM_STATS        2

#define AF_UNSPEC 0
#define AF_INET   2
#define AF_INET6  10
#define LSM_SIN6_LEN_RFC2133 24 /* the shortest sockaddr_in6 inet6 accepts */
#define FMODE_EXEC_BIT 0x20     /* FMODE_EXEC: the open of an exec'd file */
#define SIGKILL_BIT    (1ULL << (9 - 1))
#define EPERM 1

/* Same as wafio_trace.c: the agent replaces this map with the trace object's. */
#define TRACE_MAX_PROTECTED 1024
#define TRACE_NSEC_PER_USER_HZ_TICK 10000000ULL

/* Written last by the agent at every policy change (layout in lsm_linux.go). */
struct lsm_ctl {
    __u32 enabled;
    __u32 agent_pid;
    __u64 hook_mask[LSM_HOOKS]; /* slots that apply at each hook */
    __u64 need_name;            /* slots with a process name condition */
    __u64 need_path;            /* slots with a path condition */
    __u64 need_extra;           /* slots with a uid, IP or port condition */
};

struct lsm_slot {
    __u32 policy_id;
    __u32 flags;              /* LSM_NEED_* */
    __u32 uid;
    __be32 ip;
    __u16 ports[LSM_PORTS];   /* host order, 0 = unused */
};

/* struct trace_config of wafio_trace.h. */
struct trace_config {
    __u32 enabled;
    __u32 event_mask_lo;
    __u32 min_severity;
    __u32 filter_own_pid;
    __u32 agent_pid;
    __u32 _pad[3];
};

/* What a hook read from wafio_lsm_ctl, once: the agent rewrites the control
 * while hooks run. */
struct lsm_view {
    __u64 cand;
    __u64 need_name;
    __u64 need_path;
    __u64 need_extra;
};

struct lsm_path_key {
    __u32 prefixlen;
    char data[LSM_PATH_LEN];
};

struct lsm_scratch {
    struct lsm_path_key path;
    char name[LSM_NAME_LEN];
    char raw[LSM_PATH_LEN];
    /* lsm_extra's inputs, read from here at every slot (see there). */
    __u64 cand;
    __u32 uid;
    __be32 ip;
    __u16 port;
    __u16 pad[3];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct lsm_ctl);
    __uint(max_entries, 1);
} wafio_lsm_ctl SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct lsm_slot);
    __uint(max_entries, LSM_SLOTS);
} wafio_lsm_slots SEC(".maps");

/* Lower-cased process name or exec basename, NUL padded -> slot mask. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, char[LSM_NAME_LEN]);
    __type(value, __u64);
    __uint(max_entries, 1024);
} wafio_lsm_names SEC(".maps");

/* Path prefix -> mask of every slot whose prefix it starts with, so the
 * longest match carries the shorter ones too (the agent computes it). */
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct lsm_path_key);
    __type(value, __u64);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 1024);
} wafio_lsm_paths SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, LSM_STATS);
} wafio_lsm_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct lsm_scratch);
    __uint(max_entries, 1);
} wafio_lsm_scratch SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct trace_config);
    __uint(max_entries, 1);
} trace_config_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);   /* tgid */
    __type(value, __u64); /* start time, USER_HZ ticks */
    __uint(max_entries, TRACE_MAX_PROTECTED);
} trace_protected_tgids SEC(".maps");

/* Every loop is unrolled: verifiers before 6.x take a bounded loop whose
 * counter they do not track precisely for an infinite one. */

/* Constant returns in their own subprograms: clang otherwise folds them into
 * arithmetic the verifier cannot prove lies in [-4095, 0]. */
static __noinline int lsm_deny(void)  { return -EPERM; }
static __noinline int lsm_allow(void) { return 0; }

static __always_inline void lsm_count(__u32 idx)
{
    __u64 *n = bpf_map_lookup_elem(&wafio_lsm_stats, &idx);
    if (n)
        *n += 1; /* per CPU: no atomic needed */
}

static __always_inline char lsm_lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? c + 32 : c;
}

/* The gate every hook passes first. Fills *v with the slots that apply at
 * this hook and returns 1 when SIGKILL is pending; v->cand 0 and 0 returned
 * means allow. */
static __always_inline int lsm_gate(__u32 hook, struct lsm_view *v)
{
    __u32 zero = 0;
    v->cand = 0;
    struct lsm_ctl *ctl = bpf_map_lookup_elem(&wafio_lsm_ctl, &zero);
    if (!ctl || !ctl->enabled || hook >= LSM_HOOKS)
        return 0;
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    if (tgid <= 1 || tgid == ctl->agent_pid)
        return 0;
    v->cand = ctl->hook_mask[hook];
    v->need_name = ctl->need_name;
    v->need_path = ctl->need_path;
    v->need_extra = ctl->need_extra;
    struct task_struct *task = (void *)bpf_get_current_task();
    int killed = (BPF_CORE_READ(task, pending.signal.sig[0]) & SIGKILL_BIT) != 0;
    if (v->cand) {
        struct trace_config *tc = bpf_map_lookup_elem(&trace_config_map, &zero);
        __u32 ev = lsm_hook_event[hook];
        if (!BPF_CORE_READ(task, mm) || !tc || !tc->enabled ||
            tc->min_severity > lsm_hook_floor[hook] || !(tc->event_mask_lo & (1U << (ev - 1))))
            v->cand = 0;
    }
    if (!v->cand && !killed)
        return 0;
    __u64 *ticks = bpf_map_lookup_elem(&trace_protected_tgids, &tgid);
    if (ticks) {
        __u64 start = BPF_CORE_READ(task, group_leader, start_boottime);
        if (start / TRACE_NSEC_PER_USER_HZ_TICK == *ticks) {
            v->cand = 0;
            return 0;
        }
    }
    return killed;
}

/* Slots the current process name rules out: those with a name condition the
 * comm (and, for exec, the basename in s->name) does not meet. */
static __always_inline __u64 lsm_name_mask(struct lsm_scratch *s, int exec)
{
    __u64 mask = 0;
    if (exec) {
        __u64 *m = bpf_map_lookup_elem(&wafio_lsm_names, s->name);
        if (m)
            mask |= *m;
    }
    __builtin_memset(s->name, 0, sizeof(s->name));
    bpf_get_current_comm(s->name, LSM_COMM_LEN);
    #pragma clang loop unroll(full)
    for (int i = 0; i < LSM_COMM_LEN; i++)
        s->name[i] = lsm_lower(s->name[i]);
    __u64 *m = bpf_map_lookup_elem(&wafio_lsm_names, s->name);
    if (m)
        mask |= *m;
    return mask;
}

static __always_inline int lsm_port_hit(struct lsm_slot *slot, __u16 port)
{
    #pragma clang loop unroll(full)
    for (int p = 0; p < LSM_PORTS; p++)
        if (slot->ports[p] == port)
            return 1;
    return 0;
}

/* Whether one of s->cand meets its uid, IP and port conditions. Every input
 * is loaded again from the scratch map at each slot: a register would carry
 * what one slot's branches learnt about it (a bit of cand, ip != 0) into the
 * next slot, and the verifier would walk every combination. */
static __always_inline int lsm_extra(struct lsm_scratch *s)
{
    volatile struct lsm_scratch *v = s;
    #pragma clang loop unroll(full)
    for (__u32 i = 0; i < LSM_SLOTS; i++) {
        if (!(v->cand & (1ULL << i)))
            continue;
        __u32 key = i; /* i itself stays out of the stack */
        struct lsm_slot *slot = bpf_map_lookup_elem(&wafio_lsm_slots, &key);
        if (!slot)
            continue;
        if ((slot->flags & LSM_NEED_UID) && slot->uid != v->uid)
            continue;
        if ((slot->flags & LSM_NEED_IP) && (!v->ip || slot->ip != v->ip))
            continue;
        if ((slot->flags & LSM_NEED_PORT) && (!v->port || !lsm_port_hit(slot, v->port)))
            continue;
        return 1;
    }
    return 0;
}

/* The verdict once the gate passed. exec: s->name holds the exec basename,
 * path: s->path holds a resolved path. */
static __always_inline int lsm_decide(struct lsm_view *v, int pending, struct lsm_scratch *s,
                                      int exec, int path, __be32 ip, __u16 port)
{
    if (pending) {
        lsm_count(LSM_STAT_PENDING);
        return lsm_deny();
    }
    __u64 cand = v->cand;
    if (cand & v->need_name)
        cand &= ~v->need_name | (s ? lsm_name_mask(s, exec) : 0);
    if (cand & v->need_path) {
        __u64 pmask = 0;
        if (path && s) {
            s->path.prefixlen = LSM_PATH_LEN * 8;
            __u64 *m = bpf_map_lookup_elem(&wafio_lsm_paths, &s->path);
            if (m)
                pmask = *m;
        }
        cand &= ~v->need_path | pmask;
    }
    if (!(cand & ~v->need_extra)) {
        if (!cand || !s)
            return lsm_allow();
        s->cand = cand;
        s->uid = (__u32)bpf_get_current_uid_gid();
        s->ip = ip;
        s->port = port;
        if (!lsm_extra(s))
            return lsm_allow();
    }
    lsm_count(LSM_STAT_POLICY);
    return lsm_deny();
}

static __always_inline struct lsm_scratch *lsm_scratch(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&wafio_lsm_scratch, &zero);
}

SEC("lsm/bprm_check_security")
int BPF_PROG(wafio_lsm_exec, struct linux_binprm *bprm)
{
    struct lsm_view v;
    int pending = lsm_gate(LSM_HOOK_EXEC, &v);
    if (!v.cand && !pending)
        return lsm_allow();
    struct lsm_scratch *s = lsm_scratch();
    if (!s)
        return lsm_decide(&v, pending, 0, 1, 0, 0, 0);
    /* Basename of the path as the caller gave it, as the trace event names
     * it: found by a backward scan of at most LSM_NAME_LEN bytes (a longer
     * basename matches no term), then read straight into s->name. */
    __builtin_memset(s->name, 0, sizeof(s->name));
    const char *fn = BPF_CORE_READ(bprm, filename);
    int n = fn ? bpf_probe_read_kernel_str(s->raw, sizeof(s->raw), fn) : 0;
    int start = -1;
    #pragma clang loop unroll(full)
    for (int j = 0; j < LSM_NAME_LEN; j++) {
        int i = n - 2 - j; /* n counts the NUL */
        if (i < 0) {
            start = 0;
            break;
        }
        if (s->raw[i & (LSM_PATH_LEN - 1)] == '/') {
            start = i + 1;
            break;
        }
    }
    if (start >= 0 && start < LSM_PATH_LEN &&
        bpf_probe_read_kernel_str(s->name, sizeof(s->name), fn + start) < LSM_NAME_LEN) {
        #pragma clang loop unroll(full)
        for (int j = 0; j < LSM_NAME_LEN; j++)
            s->name[j] = lsm_lower(s->name[j]);
    } else {
        __builtin_memset(s->name, 0, sizeof(s->name));
    }
    /* A direct load: bpf_d_path needs the BTF pointer, not a probe-read copy. */
    struct file *file = bprm->file;
    int path = file && bpf_d_path(&file->f_path, s->path.data, sizeof(s->path.data)) > 0;
    return lsm_decide(&v, pending, s, 1, path, 0, 0);
}

/* An open with O_CREAT has created the file before this hook runs: the denial
 * leaves it empty, unopened. An O_TRUNC open is denied before the truncation. */
SEC("lsm/file_open")
int BPF_PROG(wafio_lsm_open, struct file *file)
{
    /* The open of a binary for exec is the exec hook's, not an openat. */
    if (file->f_mode & FMODE_EXEC_BIT)
        return lsm_allow();
    struct lsm_view v;
    int pending = lsm_gate(LSM_HOOK_OPEN, &v);
    if (!v.cand && !pending)
        return lsm_allow();
    struct lsm_scratch *s = lsm_scratch();
    if (!s)
        return lsm_decide(&v, pending, 0, 0, 0, 0, 0);
    int path = bpf_d_path(&file->f_path, s->path.data, sizeof(s->path.data)) > 0;
    return lsm_decide(&v, pending, s, 0, path, 0, 0);
}

/* The IPv4 peer of a destination: AF_INET, or AF_INET6 carrying an
 * IPv4-mapped address (a dual-stack socket reaches it over IPv4). 0 when the
 * destination names no IPv4 peer or is shorter than its family needs. */
static __always_inline int lsm_ipv4(struct sockaddr *address, int addrlen, __u16 fam,
                                    __be32 *addr, __u16 *port)
{
    if (fam == AF_INET) {
        struct sockaddr_in sin = {};
        if (addrlen < (int)sizeof(sin))
            return 0;
        bpf_probe_read_kernel(&sin, sizeof(sin), address);
        *addr = sin.sin_addr.s_addr;
        *port = __builtin_bswap16(sin.sin_port);
        return 1;
    }
    if (fam == AF_INET6) {
        struct sockaddr_in6 sin6 = {};
        if (addrlen < LSM_SIN6_LEN_RFC2133)
            return 0;
        bpf_probe_read_kernel(&sin6, sizeof(sin6), address);
        const __u8 *b = sin6.sin6_addr.in6_u.u6_addr8;
        if (sin6.sin6_addr.in6_u.u6_addr32[0] || sin6.sin6_addr.in6_u.u6_addr32[1] ||
            b[8] || b[9] || b[10] != 0xff || b[11] != 0xff)
            return 0;
        *addr = sin6.sin6_addr.in6_u.u6_addr32[3];
        *port = __builtin_bswap16(sin6.sin6_port);
        return 1;
    }
    return 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(wafio_lsm_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
    struct lsm_view v;
    int pending = lsm_gate(LSM_HOOK_CONNECT, &v);
    if (!v.cand && !pending)
        return lsm_allow();
    __be32 ip = 0;
    __u16 port = 0;
    lsm_ipv4(address, addrlen, BPF_CORE_READ(address, sa_family), &ip, &port);
    return lsm_decide(&v, pending, lsm_scratch(), 0, 0, ip, port);
}

/* Every socket write passes here; only a send that names a destination
 * (sendto, sendmsg with msg_name) is a traced sendto's operation. A sendmsg
 * with a destination, and an AF_UNSPEC destination on an AF_INET socket, are
 * matched as well: the trace exports neither, so they would bypass a policy. */
SEC("lsm/socket_sendmsg")
int BPF_PROG(wafio_lsm_send, struct socket *sock, struct msghdr *msg, int size)
{
    struct sockaddr *name = BPF_CORE_READ(msg, msg_name);
    if (!name)
        return lsm_allow();
    struct lsm_view v;
    int pending = lsm_gate(LSM_HOOK_SEND, &v);
    if (!v.cand && !pending)
        return lsm_allow();
    __be32 ip = 0;
    __u16 port = 0;
    __u16 fam = BPF_CORE_READ(name, sa_family);
    /* udp_sendmsg and raw_sendmsg take AF_UNSPEC on an AF_INET socket as AF_INET. */
    if (fam == AF_UNSPEC && BPF_CORE_READ(sock, sk, __sk_common.skc_family) == AF_INET)
        fam = AF_INET;
    lsm_ipv4(name, BPF_CORE_READ(msg, msg_namelen), fam, &ip, &port);
    return lsm_decide(&v, pending, lsm_scratch(), 0, 0, ip, port);
}

SEC("lsm/kernel_read_file")
int BPF_PROG(wafio_lsm_module_file, struct file *file, enum kernel_read_file_id id)
{
    if (id != bpf_core_enum_value(enum kernel_read_file_id, READING_MODULE))
        return lsm_allow();
    struct lsm_view v;
    int pending = lsm_gate(LSM_HOOK_MODULE_FILE, &v);
    if (!v.cand && !pending)
        return lsm_allow();
    return lsm_decide(&v, pending, lsm_scratch(), 0, 0, 0, 0);
}

SEC("lsm/kernel_load_data")
int BPF_PROG(wafio_lsm_module_data, enum kernel_load_data_id id)
{
    if (id != bpf_core_enum_value(enum kernel_load_data_id, LOADING_MODULE))
        return lsm_allow();
    struct lsm_view v;
    int pending = lsm_gate(LSM_HOOK_MODULE_DATA, &v);
    if (!v.cand && !pending)
        return lsm_allow();
    return lsm_decide(&v, pending, lsm_scratch(), 0, 0, 0, 0);
}

SEC("lsm/bpf")
int BPF_PROG(wafio_lsm_bpf, int cmd)
{
    struct lsm_view v;
    int pending = lsm_gate(LSM_HOOK_BPF, &v);
    if (!v.cand && !pending)
        return lsm_allow();
    return lsm_decide(&v, pending, lsm_scratch(), 0, 0, 0, 0);
}
