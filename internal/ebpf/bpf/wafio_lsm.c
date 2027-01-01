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
 * policy, since they make no traced syscall. A condition that cannot be checked
 * denies nothing and is counted. trace_protected_tgids and
 * trace_config_map are the trace object's maps, shared at load.
 *
 * Hooks: bprm_check_security (exec), file_open, path_mknod (the creation of
 * an O_CREAT open) and path_truncate, socket_connect, socket_sendmsg
 * (addressed sends), kernel_read_file and kernel_load_data (module loads),
 * bpf, path_unlink and path_rmdir, path_rename (old and new name),
 * path_link and path_symlink (policies with full coverage only), path_chmod,
 * path_chown and socket_create. Each program is optional: the
 * agent drops one the kernel refuses (bpf_d_path needs 5.11 in exec and open;
 * the path_* hooks need CONFIG_SECURITY_PATH) and keeps the others. The kernel
 * calls them only when bpf is in its LSM list (boot parameter lsm=). */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define LSM_SLOTS     64
#define LSM_SETS      2  /* of tables: one in force, one the agent can write */
#define LSM_PATH_LEN  256
#define LSM_DEPTH     32 /* directories and mount points a walked path crosses */
#define LSM_NAME_LEN  64
#define LSM_COMM_LEN  16
#define LSM_PF_IO_WORKER 0x10
#define LSM_PORTS     8
#define LSM_SCRATCHES 4 /* hooks of one CPU that can hold a scratch at once */

#define LSM_HOOK_EXEC        0
#define LSM_HOOK_OPEN        1
#define LSM_HOOK_CONNECT     2
#define LSM_HOOK_SEND        3
#define LSM_HOOK_MODULE_FILE 4 /* finit_module */
#define LSM_HOOK_MODULE_DATA 5 /* init_module */
#define LSM_HOOK_BPF         6
#define LSM_HOOK_UNLINK      7
#define LSM_HOOK_RENAME      8
#define LSM_HOOK_CHMOD       9
#define LSM_HOOK_CHOWN       10
#define LSM_HOOK_SOCKET      11
#define LSM_HOOKS            12

/* Per hook: the trace event whose export a policy match needs, and the lowest
 * severity the trace object gives it (lsmEventHooks in lsm_policy.go). */
static const __u32 lsm_hook_event[LSM_HOOKS] = { 1, 3, 4, 28, 18, 27, 29, 9, 10, 11, 12, 21 };
static const __u32 lsm_hook_floor[LSM_HOOKS] = { 0, 0, 0, 0, 4, 4, 0, 1, 1, 1, 1, 0 };

#define LSM_NEED_UID  (1U << 0)
#define LSM_NEED_IP   (1U << 1)
#define LSM_NEED_PORT (1U << 2)
#define LSM_FULL      (1U << 3) /* the policy has full coverage */

/* What a hook knows of the path: LSM_PATH_CUT has its first 255 bytes, which hold every
 * prefix a policy can name. Only policies with full coverage match it. */
#define LSM_PATH_UNKNOWN (-1)
#define LSM_PATH_WHOLE   1
#define LSM_PATH_CUT     2

#define LSM_STAT_POLICY  0 /* denied by a compiled Kill policy */
#define LSM_STAT_PENDING 1 /* denied because SIGKILL was pending */
#define LSM_STAT_ARMED   2 /* denied by an arm of a correlation chain */
#define LSM_STAT_UNSURE  3 /* a condition of a policy could not be checked: not denied for it */
#define LSM_STATS        4

/* lsm_arm.flags and lsm_view.armed: connect and send are denied only to a
 * public address (dest_scope public of the chain's last stage). */
#define LSM_ARM_ON     1
#define LSM_ARM_PUBLIC 2

#define AF_UNSPEC 0
#define AF_INET   2
#define AF_INET6  10
#define LSM_SIN6_LEN_RFC2133 24 /* the shortest sockaddr_in6 inet6 accepts */
#define FMODE_EXEC_BIT 0x20     /* FMODE_EXEC: the open of an exec'd file */
#define FMODE_WRITE_BIT 0x2
#define FMODE_NOACCOUNT_BIT 0x20000000 /* a backing file: overlayfs opens it behind its own */
#define SIGKILL_BIT    (1ULL << (9 - 1))
#define EPERM 1

/* Same as wafio_trace.c: the agent replaces this map with the trace object's. */
#define TRACE_MAX_PROTECTED 1024
#define TRACE_NSEC_PER_USER_HZ_TICK 10000000ULL

/* The masks of one set of tables. */
struct lsm_masks {
    __u64 hook_mask[LSM_HOOKS]; /* slots that apply at each hook */
    __u64 need_name;            /* slots with a process name condition */
    __u64 need_path;            /* slots with a path condition */
    __u64 need_extra;           /* slots with a uid, IP or port condition */
};

/* Written last by the agent at every policy change (layout in lsm_policy.go). A hook
 * reads set once and works on the masks, slots, names and paths of that set. The agent
 * writes a set that is not in force, and only once no hook can still read it: an update
 * of a map of maps returns after the hooks that run have ended. Of the set in force it
 * changes the hook masks alone, to 0. */
struct lsm_ctl {
    __u32 enabled;
    __u32 agent_pid;
    __u32 set; /* the one in force */
    __u32 pad;
    struct lsm_masks masks[LSM_SETS];
};

struct lsm_slot {
    __u32 policy_id;
    __u32 flags;              /* LSM_NEED_*, LSM_FULL */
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
 * while hooks run. A hook that checks two names reads it once for both. */
struct lsm_view {
    __u32 set;
    __u64 cand;
    __u64 need_name;
    __u64 need_path;
    __u64 need_extra;
    __u64 full;        /* slots that apply only with full coverage */
    __u32 armed;       /* LSM_ARM_*: an arm of a correlation chain applies */
    __u32 dest_public; /* connect and send: the destination is public */
};

/* An arm: a correlation chain with action kill reached its last stage but
 * one for this process (wafio_lsm_arm_task, by tgid) or cgroup
 * (wafio_lsm_arm_cgroup), so its last step is denied until expires_ns. The
 * agent writes the union of the arms of every chain of the entity. */
struct lsm_arm {
    __u64 start_ticks; /* the process's start, USER_HZ ticks; 0 for a cgroup */
    __u64 expires_ns;  /* bpf_ktime_get_ns() deadline */
    __u64 hooks;       /* 1 << LSM_HOOK_* */
    __u32 flags;       /* LSM_ARM_PUBLIC */
    __u32 pad;
};

struct lsm_path_key {
    __u32 prefixlen;
    char data[LSM_PATH_LEN];
};

struct lsm_scratch {
    __u64 busy; /* hooks that hold it or ask for it (lsm_scratch) */
    struct lsm_path_key path;
    char name[LSM_NAME_LEN];
    char raw[LSM_PATH_LEN];
    /* lsm_extra's inputs, read from here at every slot (see there). */
    __u64 cand;
    __u64 full;
    __u32 uid;
    __be32 ip;
    __u16 port;
    __u16 pad;
    __u32 first; /* slot of the set in force */
    /* lsm_walk_path: the dentry of each level, 0 for a mount crossing, and
     * the path it builds, twice the key's size so every write is in bounds. */
    __u64 comp[LSM_DEPTH];
    char build[2 * LSM_PATH_LEN];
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
    __uint(max_entries, LSM_SETS * LSM_SLOTS);
} wafio_lsm_slots SEC(".maps");

/* Lower-cased process name or exec basename, NUL padded -> slot mask. One map a set. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, char[LSM_NAME_LEN]);
    __type(value, __u64);
    __uint(max_entries, 1024);
} wafio_lsm_names SEC(".maps"), wafio_lsm_names2 SEC(".maps");

/* Path prefix -> mask of every slot whose prefix it starts with, so the
 * longest match carries the shorter ones too (the agent computes it). One map a set. */
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct lsm_path_key);
    __type(value, __u64);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 1024);
} wafio_lsm_paths SEC(".maps"), wafio_lsm_paths2 SEC(".maps");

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
    __uint(max_entries, LSM_SCRATCHES);
} wafio_lsm_scratch SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct trace_config);
    __uint(max_entries, 1);
} trace_config_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u32); /* tgid */
    __type(value, struct lsm_arm);
    __uint(max_entries, 4096);
} wafio_lsm_arm_task SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64); /* cgroup id */
    __type(value, struct lsm_arm);
    __uint(max_entries, 1024);
} wafio_lsm_arm_cgroup SEC(".maps");

/* The latest expires_ns of any arm: no lookup in the arm maps after it. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} wafio_lsm_arm_until SEC(".maps");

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
    v->full = 0;
    v->armed = 0;
    v->dest_public = 0;
    struct lsm_ctl *ctl = bpf_map_lookup_elem(&wafio_lsm_ctl, &zero);
    if (!ctl || !ctl->enabled || hook >= LSM_HOOKS)
        return 0;
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    if (tgid <= 1 || tgid == ctl->agent_pid)
        return 0;
    v->set = *(volatile __u32 *)&ctl->set & (LSM_SETS - 1);
    struct lsm_masks *m = &ctl->masks[v->set];
    v->cand = m->hook_mask[hook];
    v->need_name = m->need_name;
    v->need_path = m->need_path;
    v->need_extra = m->need_extra;
    struct task_struct *task = (void *)bpf_get_current_task();
    int killed = (BPF_CORE_READ(task, pending.signal.sig[0]) & SIGKILL_BIT) != 0;
    __u64 *until = bpf_map_lookup_elem(&wafio_lsm_arm_until, &zero);
    if (until && *until) {
        __u64 now = bpf_ktime_get_ns();
        if (now < *until) {
            /* LSM_ARM_PUBLIC narrows connect and send only. */
            __u32 net = (hook == LSM_HOOK_CONNECT || hook == LSM_HOOK_SEND) ? LSM_ARM_PUBLIC : 0;
            struct lsm_arm *a = bpf_map_lookup_elem(&wafio_lsm_arm_task, &tgid);
            if (a && (a->hooks & (1ULL << hook)) && now < a->expires_ns &&
                BPF_CORE_READ(task, group_leader, start_boottime) / TRACE_NSEC_PER_USER_HZ_TICK == a->start_ticks)
                v->armed = LSM_ARM_ON | (a->flags & net);
            if (!v->armed) {
                __u64 cg = bpf_get_current_cgroup_id();
                a = bpf_map_lookup_elem(&wafio_lsm_arm_cgroup, &cg);
                if (a && (a->hooks & (1ULL << hook)) && now < a->expires_ns)
                    v->armed = LSM_ARM_ON | (a->flags & net);
            }
        }
    }
    if (v->cand) {
        struct trace_config *tc = bpf_map_lookup_elem(&trace_config_map, &zero);
        __u32 ev = lsm_hook_event[hook];
        if (!BPF_CORE_READ(task, mm) || !tc || !tc->enabled ||
            tc->min_severity > lsm_hook_floor[hook] || !(tc->event_mask_lo & (1U << (ev - 1))))
            v->cand = 0;
    }
    if (!v->cand && !killed && !v->armed)
        return 0;
    __u64 *ticks = bpf_map_lookup_elem(&trace_protected_tgids, &tgid);
    if (ticks) {
        __u64 start = BPF_CORE_READ(task, group_leader, start_boottime);
        if (start / TRACE_NSEC_PER_USER_HZ_TICK == *ticks) {
            v->cand = 0;
            v->armed = 0;
            return 0;
        }
    }
    return killed;
}

static __always_inline __u64 *lsm_name(__u32 set, const char *name)
{
    return set ? bpf_map_lookup_elem(&wafio_lsm_names2, name)
               : bpf_map_lookup_elem(&wafio_lsm_names, name);
}

/* Slots the current process name rules out: those with a name condition the
 * comm (and, for exec, the basename in s->name) does not meet. */
static __always_inline __u64 lsm_name_mask(struct lsm_scratch *s, __u32 set, int exec)
{
    __u64 mask = 0;
    if (exec) {
        __u64 *m = lsm_name(set, s->name);
        if (m)
            mask |= *m;
    }
    __builtin_memset(s->name, 0, sizeof(s->name));
    /* The kernel names a worker of io_uring iou-wrk-<id>. The work is the program's. */
    struct task_struct *task = (void *)bpf_get_current_task();
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    if (BPF_CORE_READ(task, flags) & LSM_PF_IO_WORKER)
        bpf_core_read_str(s->name, LSM_COMM_LEN, &leader->comm);
    else
        bpf_get_current_comm(s->name, LSM_COMM_LEN);
    #pragma clang loop unroll(full)
    for (int i = 0; i < LSM_COMM_LEN; i++)
        s->name[i] = lsm_lower(s->name[i]);
    __u64 *m = lsm_name(set, s->name);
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

/* Whether one of s->cand meets its coverage, uid, IP and port conditions. Every input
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
        __u32 key = v->first + i;
        struct lsm_slot *slot = bpf_map_lookup_elem(&wafio_lsm_slots, &key);
        if (!slot)
            continue;
        if ((v->full & (1ULL << i)) && !(slot->flags & LSM_FULL))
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

/* A hook can be preempted by another task's on its CPU, so it claims a scratch of
 * its own. The kernel keeps it on the CPU, and only the one hook that finds the
 * count at 1 after adding itself has the scratch. 0: all are taken. */
static __always_inline struct lsm_scratch *lsm_scratch(void)
{
    #pragma clang loop unroll(full)
    for (__u32 i = 0; i < LSM_SCRATCHES; i++) {
        __u32 key = i;
        struct lsm_scratch *s = bpf_map_lookup_elem(&wafio_lsm_scratch, &key);
        if (!s)
            return 0;
        __sync_fetch_and_add(&s->busy, 1);
        if (*(volatile __u64 *)&s->busy == 1)
            return s;
        __sync_fetch_and_add(&s->busy, -1);
    }
    return 0;
}

/* The verdict once the gate passed. exec: 1 s->name holds the exec basename, -1
 * its path is too long to know it. path: LSM_PATH_*, with the path in s->path, or 0 for
 * a hook without one. A condition that cannot be checked does not
 * deny: the agent sees the count, and the kill path decides on the event. */
static __always_inline int lsm_verdict(struct lsm_view *v, int pending, struct lsm_scratch *s,
                                       int exec, int path, __be32 ip, __u16 port)
{
    if (pending) {
        lsm_count(LSM_STAT_PENDING);
        return lsm_deny();
    }
    if (v->armed && (!(v->armed & LSM_ARM_PUBLIC) || v->dest_public)) {
        lsm_count(LSM_STAT_ARMED);
        return lsm_deny();
    }
    __u64 cand = v->cand, full = v->full, unsure = 0;
    if (cand & v->need_name) {
        __u64 names = s ? lsm_name_mask(s, v->set, exec > 0) : 0;
        if ((!s || exec < 0) && (cand & v->need_name & ~names))
            lsm_count(LSM_STAT_UNSURE);
        cand &= ~v->need_name | names;
    }
    if (cand & v->need_path) {
        __u64 pmask = 0;
        if (path < 0)
            lsm_count(LSM_STAT_UNSURE);
        if (path > 0 && s) {
            s->path.prefixlen = LSM_PATH_LEN * 8;
            __u64 *m = v->set ? bpf_map_lookup_elem(&wafio_lsm_paths2, &s->path)
                              : bpf_map_lookup_elem(&wafio_lsm_paths, &s->path);
            if (m)
                pmask = *m;
        }
        cand &= ~v->need_path | pmask;
        if (path == LSM_PATH_CUT) {
            unsure = cand & v->need_path & ~full;
            full |= v->need_path;
        }
    }
    if (!(cand & ~(v->need_extra | full))) {
        if (!cand)
            return lsm_allow();
        if (!s) {
            lsm_count(LSM_STAT_UNSURE);
            return lsm_allow();
        }
        s->cand = cand;
        s->full = full;
        s->first = v->set * LSM_SLOTS;
        s->uid = (__u32)bpf_get_current_uid_gid();
        s->ip = ip;
        s->port = port;
        if (!lsm_extra(s)) {
            if (unsure)
                lsm_count(LSM_STAT_UNSURE);
            return lsm_allow();
        }
    }
    lsm_count(LSM_STAT_POLICY);
    return lsm_deny();
}

/* lsm_verdict, and the scratch is free again. */
static __always_inline int lsm_decide(struct lsm_view *v, int pending, struct lsm_scratch *s,
                                      int exec, int path, __be32 ip, __u16 port)
{
    int ret = lsm_verdict(v, pending, s, exec, path, ip, port);
    if (s)
        __sync_fetch_and_add(&s->busy, -1);
    return ret;
}

static __always_inline int lsm_walk_path(struct lsm_scratch *s, struct vfsmount *vm,
                                         struct dentry *start, struct dentry *leaf);

/* The path of an open file. Where it does not fit, its first bytes: from the root of the
 * mount namespace, also in a chroot. */
static __always_inline int lsm_file_path(struct lsm_scratch *s, struct file *file)
{
    if (bpf_d_path(&file->f_path, s->path.data, sizeof(s->path.data)) > 0)
        return LSM_PATH_WHOLE;
    return lsm_walk_path(s, BPF_CORE_READ(file, f_path.mnt), BPF_CORE_READ(file, f_path.dentry), 0) > 0
               ? LSM_PATH_CUT : LSM_PATH_UNKNOWN;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(wafio_lsm_exec, struct linux_binprm *bprm)
{
    struct lsm_view v;
    int pending = lsm_gate(LSM_HOOK_EXEC, &v);
    if (!v.cand && !pending && !v.armed)
        return lsm_allow();
    struct lsm_scratch *s = lsm_scratch();
    if (!s)
        return lsm_decide(&v, pending, 0, -1, -1, 0, 0);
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
    int path = file ? lsm_file_path(s, file) : LSM_PATH_UNKNOWN;
    return lsm_decide(&v, pending, s, n < LSM_PATH_LEN ? 1 : -1, path, 0, 0);
}

/* Whether the kernel opens the file of a fanotify event for its reader: inside a read
 * call, with no path walk, neither a backing file nor one the reader could write. That is
 * no call of the reader, and a refusal would also fail an open that waits for the reader's
 * permission answer. The mode bits fanotify sets on the file do not tell it: stable
 * kernels renumber them, and other files carry them too. */
static __always_inline int lsm_event_file(struct file *file)
{
    struct task_struct *task = (void *)bpf_get_current_task();
    if ((file->f_mode & (FMODE_WRITE_BIT | FMODE_NOACCOUNT_BIT)) || BPF_CORE_READ(task, nameidata))
        return 0;
    struct pt_regs *regs;
    if (bpf_core_enum_value_exists(enum bpf_func_id, BPF_FUNC_task_pt_regs))
        regs = (struct pt_regs *)bpf_task_pt_regs(bpf_get_current_task_btf());
    else /* before Linux 5.15: the top of the 16 KiB kernel stack */
        regs = (struct pt_regs *)((char *)BPF_CORE_READ(task, stack) + 16384 -
                                  bpf_core_type_size(struct pt_regs));
    /* From user code, and the call has no result yet (-ENOSYS). */
    if ((BPF_CORE_READ(regs, cs) & 3) != 3 || BPF_CORE_READ(regs, ax) != (unsigned long)-38)
        return 0;
    switch (BPF_CORE_READ(regs, orig_ax)) {
    case 0: case 19: case 327:  /* read, readv, preadv2 */
    case 3: case 145: case 378: /* the same of a 32-bit program */
        return 1;
    }
    return 0;
}

/* An open with O_CREAT has created the file before this hook runs: the denial
 * leaves it empty, unopened. An O_TRUNC open is denied before the truncation. */
SEC("lsm/file_open")
int BPF_PROG(wafio_lsm_open, struct file *file)
{
    /* The kernel keeps the flag of an exec's open in f_flags, not in f_mode, so this test
     * passes no open over: an openat policy also refuses an exec of a file it names. */
    if (file->f_mode & FMODE_EXEC_BIT)
        return lsm_allow();
    if (lsm_event_file(file))
        return lsm_allow();
    struct lsm_view v;
    int pending = lsm_gate(LSM_HOOK_OPEN, &v);
    if (!v.cand && !pending && !v.armed)
        return lsm_allow();
    struct lsm_scratch *s = lsm_scratch();
    if (!s)
        return lsm_decide(&v, pending, 0, 0, -1, 0, 0);
    return lsm_decide(&v, pending, s, 0, lsm_file_path(s, file), 0, 0);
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

/* dest_scope public of the control plane (shared/tracefilter destScope): not
 * loopback, unspecified, multicast, broadcast, private (RFC 1918, RFC 4193),
 * link-local or CGNAT. */
static __always_inline int lsm_v4_public(__be32 ip)
{
    __u32 a = __builtin_bswap32(ip);
    if ((a >> 24) == 10 || (a >> 24) == 127 || (a & 0xfff00000) == 0xac100000 ||
        (a & 0xffff0000) == 0xc0a80000 || (a & 0xffff0000) == 0xa9fe0000 ||
        (a & 0xffc00000) == 0x64400000 || (a >> 28) == 0xe || a == 0 || a == 0xffffffff)
        return 0;
    return 1;
}

static __always_inline int lsm_v6_public(struct sockaddr *address, int addrlen)
{
    struct sockaddr_in6 sin6 = {};
    if (addrlen < LSM_SIN6_LEN_RFC2133)
        return 0;
    bpf_probe_read_kernel(&sin6, sizeof(sin6), address);
    const __u8 *b = sin6.sin6_addr.in6_u.u6_addr8;
    const __u32 *w = sin6.sin6_addr.in6_u.u6_addr32;
    if (b[0] == 0xff || (b[0] & 0xfe) == 0xfc || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80))
        return 0; /* multicast, ULA, link-local */
    if (!w[0] && !w[1] && !w[2] && !b[12] && !b[13] && !b[14] && b[15] <= 1)
        return 0; /* :: and ::1 */
    return 1;
}

/* A port is a port in both families: the agent kills for an IPv6 one too. */
static __always_inline __u16 lsm_v6_port(struct sockaddr *address, int addrlen)
{
    if (addrlen < LSM_SIN6_LEN_RFC2133)
        return 0;
    return __builtin_bswap16(BPF_CORE_READ((struct sockaddr_in6 *)address, sin6_port));
}

SEC("lsm/socket_connect")
int BPF_PROG(wafio_lsm_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
    struct lsm_view v;
    int pending = lsm_gate(LSM_HOOK_CONNECT, &v);
    if (!v.cand && !pending && !v.armed)
        return lsm_allow();
    __be32 ip = 0;
    __u16 port = 0;
    __u16 fam = BPF_CORE_READ(address, sa_family);
    if (lsm_ipv4(address, addrlen, fam, &ip, &port))
        v.dest_public = lsm_v4_public(ip);
    else if (fam == AF_INET6) {
        v.dest_public = lsm_v6_public(address, addrlen);
        port = lsm_v6_port(address, addrlen);
    }
    return lsm_decide(&v, pending, lsm_scratch(), 0, 0, ip, port);
}

/* Every socket write passes here; only a send that names a destination
 * (sendto, sendmsg with msg_name) is a traced sendto's operation. A sendmsg
 * with a destination, and an AF_UNSPEC destination on an AF_INET socket, are
 * matched as well: a policy means them too. */
SEC("lsm/socket_sendmsg")
int BPF_PROG(wafio_lsm_send, struct socket *sock, struct msghdr *msg, int size)
{
    struct sockaddr *name = BPF_CORE_READ(msg, msg_name);
    if (!name)
        return lsm_allow();
    struct lsm_view v;
    int pending = lsm_gate(LSM_HOOK_SEND, &v);
    if (!v.cand && !pending && !v.armed)
        return lsm_allow();
    __be32 ip = 0;
    __u16 port = 0;
    __u16 fam = BPF_CORE_READ(name, sa_family);
    /* udp_sendmsg and raw_sendmsg take AF_UNSPEC on an AF_INET socket as AF_INET. */
    if (fam == AF_UNSPEC && BPF_CORE_READ(sock, sk, __sk_common.skc_family) == AF_INET)
        fam = AF_INET;
    int namelen = BPF_CORE_READ(msg, msg_namelen);
    if (lsm_ipv4(name, namelen, fam, &ip, &port))
        v.dest_public = lsm_v4_public(ip);
    else if (fam == AF_INET6) {
        v.dest_public = lsm_v6_public(name, namelen);
        port = lsm_v6_port(name, namelen);
    }
    return lsm_decide(&v, pending, lsm_scratch(), 0, 0, ip, port);
}

SEC("lsm/kernel_read_file")
int BPF_PROG(wafio_lsm_module_file, struct file *file, enum kernel_read_file_id id)
{
    if (id != bpf_core_enum_value(enum kernel_read_file_id, READING_MODULE))
        return lsm_allow();
    struct lsm_view v;
    int pending = lsm_gate(LSM_HOOK_MODULE_FILE, &v);
    if (!v.cand && !pending && !v.armed)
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
    if (!v.cand && !pending && !v.armed)
        return lsm_allow();
    return lsm_decide(&v, pending, lsm_scratch(), 0, 0, 0, 0);
}

SEC("lsm/bpf")
int BPF_PROG(wafio_lsm_bpf, int cmd)
{
    struct lsm_view v;
    int pending = lsm_gate(LSM_HOOK_BPF, &v);
    if (!v.cand && !pending && !v.armed)
        return lsm_allow();
    return lsm_decide(&v, pending, lsm_scratch(), 0, 0, 0, 0);
}

/* Appends '/' and the name of dentry d at *off of s->build. 0 when the name cannot be
 * read, LSM_PATH_CUT when the path no longer fits a key. */
#ifndef barrier_var
#define barrier_var(var) asm volatile("" : "+r"(var))
#endif

/* An index into s->build the verifier can bound: clang drops a mask it can
 * prove useless, and the verifier then sees an unbounded offset. */
static __always_inline __u32 lsm_idx(__u32 i)
{
    barrier_var(i);
    return i & (LSM_PATH_LEN - 1);
}

static __always_inline int lsm_append(struct lsm_scratch *s, __u32 *off, __u64 d)
{
    const unsigned char *name = BPF_CORE_READ((struct dentry *)d, d_name.name);
    __u32 o = lsm_idx(*off);
    s->build[o] = '/';
    o++;
    int n = bpf_probe_read_kernel_str(&s->build[lsm_idx(o)], LSM_PATH_LEN, name);
    if (n <= 1)
        return 0;
    o += n - 1;
    if (o >= LSM_PATH_LEN - 1)
        return LSM_PATH_CUT;
    *off = o;
    return LSM_PATH_WHOLE;
}

/* The path of leaf (or of start itself when leaf is 0) in the mount
 * namespace of the caller, built by walking dentries and mount points up to
 * its root, into s->path. bpf_d_path is not allowed in the path_* hooks
 * before 6.x (and never in path_mknod), so these hooks walk instead. A
 * chroot does not shorten the path, unlike bpf_d_path in exec and open.
 * Returns LSM_PATH_*. */
static __always_inline int lsm_walk_path(struct lsm_scratch *s, struct vfsmount *vm,
                                         struct dentry *start, struct dentry *leaf)
{
    /* The struct mount around vm, at this kernel's offset (CO-RE). */
    struct mount *mnt = (struct mount *)((char *)vm - bpf_core_field_offset(struct mount, mnt));
    struct dentry *d = start;
    int top = 0;
    __builtin_memset(s->comp, 0, sizeof(s->comp));
    #pragma clang loop unroll(full)
    for (int i = 0; i < LSM_DEPTH; i++) {
        if (d == BPF_CORE_READ(mnt, mnt.mnt_root)) {
            struct mount *parent = BPF_CORE_READ(mnt, mnt_parent);
            if (parent == mnt) {
                top = 1;
                break;
            }
            d = BPF_CORE_READ(mnt, mnt_mountpoint);
            mnt = parent;
            continue;
        }
        struct dentry *up = BPF_CORE_READ(d, d_parent);
        if (up == d) {
            top = 1;
            break;
        }
        s->comp[i] = (__u64)d;
        d = up;
    }
    if (!top)
        return LSM_PATH_UNKNOWN;
    __u32 off = 0;
    int got = LSM_PATH_WHOLE;
    #pragma clang loop unroll(full)
    for (int i = LSM_DEPTH - 1; i >= 0; i--) {
        if (!s->comp[i])
            continue;
        got = lsm_append(s, &off, s->comp[i]);
        if (got != LSM_PATH_WHOLE)
            break;
    }
    if (got == LSM_PATH_WHOLE && leaf)
        got = lsm_append(s, &off, (__u64)leaf);
    if (!got)
        return LSM_PATH_UNKNOWN;
    if (got == LSM_PATH_CUT) {
        off = LSM_PATH_LEN - 1;
    } else if (!off) { /* the root itself */
        s->build[0] = '/';
        off = 1;
    }
    s->build[lsm_idx(off)] = 0;
    __builtin_memcpy(s->path.data, s->build, LSM_PATH_LEN);
    return got;
}

/* The gate of a hook that makes a link, which only policies with full coverage deny. */
static __always_inline int lsm_link_gate(struct lsm_view *v)
{
    int pending = lsm_gate(LSM_HOOK_RENAME, v);
    v->full = ~0ULL;
    v->armed = 0;
    return pending;
}

/* What the gate let through, for a path: dir and name, a path itself (name 0), or the file
 * at on the mount of p. */
static __always_inline int lsm_file(struct lsm_view *v, int pending, const struct path *p,
                                    struct dentry *at, struct dentry *name)
{
    if (!v->cand && !pending && !v->armed)
        return lsm_allow();
    struct lsm_scratch *s = lsm_scratch();
    if (!s)
        return lsm_decide(v, pending, 0, 0, -1, 0, 0);
    int path = lsm_walk_path(s, BPF_CORE_READ(p, mnt), at ? at : BPF_CORE_READ(p, dentry), name);
    return lsm_decide(v, pending, s, 0, path, 0, 0);
}

static __always_inline int lsm_path_hook(__u32 hook, const struct path *p, struct dentry *name)
{
    struct lsm_view v;
    int pending = lsm_gate(hook, &v);
    return lsm_file(&v, pending, p, 0, name);
}

/* The creation of a new file by an open with O_CREAT (may_o_create): file_open
 * runs only after the file exists. Also mknod(), the same creation. */
SEC("lsm/path_mknod")
int BPF_PROG(wafio_lsm_create, const struct path *dir, struct dentry *dentry)
{
    return lsm_path_hook(LSM_HOOK_OPEN, dir, dentry);
}

/* truncate() and ftruncate(): an O_TRUNC open by another way. */
SEC("lsm/path_truncate")
int BPF_PROG(wafio_lsm_truncate, const struct path *path)
{
    return lsm_path_hook(LSM_HOOK_OPEN, path, 0);
}

SEC("lsm/path_unlink")
int BPF_PROG(wafio_lsm_unlink, const struct path *dir, struct dentry *dentry)
{
    return lsm_path_hook(LSM_HOOK_UNLINK, dir, dentry);
}

/* unlinkat(AT_REMOVEDIR), which the trace reports as unlink, and rmdir(). */
SEC("lsm/path_rmdir")
int BPF_PROG(wafio_lsm_rmdir, const struct path *dir, struct dentry *dentry)
{
    return lsm_path_hook(LSM_HOOK_UNLINK, dir, dentry);
}

/* The trace matches the old name; the new one is checked as well, so a file
 * cannot be moved over a path a policy names. */
SEC("lsm/path_rename")
int BPF_PROG(wafio_lsm_rename, const struct path *old_dir, struct dentry *old_dentry,
             const struct path *new_dir, struct dentry *new_dentry)
{
    struct lsm_view v; /* the same one for both names */
    int pending = lsm_gate(LSM_HOOK_RENAME, &v);
    if (lsm_file(&v, pending, old_dir, 0, old_dentry))
        return lsm_deny();
    return lsm_file(&v, pending, new_dir, 0, new_dentry);
}

/* As for a rename, the file and the new name; both are on one mount. */
SEC("lsm/path_link")
int BPF_PROG(wafio_lsm_link, struct dentry *old_dentry, const struct path *new_dir,
             struct dentry *new_dentry)
{
    struct lsm_view v;
    int pending = lsm_link_gate(&v);
    if (lsm_file(&v, pending, new_dir, old_dentry, 0))
        return lsm_deny();
    return lsm_file(&v, pending, new_dir, 0, new_dentry);
}

/* The new name only: the text of a symlink is not certain to name a file. */
SEC("lsm/path_symlink")
int BPF_PROG(wafio_lsm_symlink, const struct path *dir, struct dentry *dentry)
{
    struct lsm_view v;
    int pending = lsm_link_gate(&v);
    return lsm_file(&v, pending, dir, 0, dentry);
}

SEC("lsm/path_chmod")
int BPF_PROG(wafio_lsm_chmod, const struct path *path)
{
    return lsm_path_hook(LSM_HOOK_CHMOD, path, 0);
}

SEC("lsm/path_chown")
int BPF_PROG(wafio_lsm_chown, const struct path *path)
{
    return lsm_path_hook(LSM_HOOK_CHOWN, path, 0);
}

/* A socket the kernel makes for itself (kern) is no process's socket(). */
SEC("lsm/socket_create")
int BPF_PROG(wafio_lsm_socket, int family, int type, int protocol, int kern)
{
    if (kern)
        return lsm_allow();
    struct lsm_view v;
    int pending = lsm_gate(LSM_HOOK_SOCKET, &v);
    if (!v.cand && !pending && !v.armed)
        return lsm_allow();
    return lsm_decide(&v, pending, lsm_scratch(), 0, 0, 0, 0);
}
