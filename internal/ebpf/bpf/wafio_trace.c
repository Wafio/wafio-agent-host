// SPDX-License-Identifier: GPL-2.0
// wafio_trace.c: Enterprise runtime security tracing via eBPF tracepoints.
//
//  Hooks 20+ syscalls across four domains:
//    • Process:    execve, execveat, clone/fork, exit, kill, prctl
//    • File:       openat, unlinkat, renameat2, fchmodat, fchownat
//    • Network:    connect, accept4, bind, socket, listen
//    • Security:   setuid, setgid, ptrace, finit_module, init_module,
//                   mount, mprotect, memfd_create, dup3, pipe2
//
//  Events are emitted into a shared BPF_MAP_TYPE_RINGBUF and consumed by the
//  Go TraceManager via cilium/ebpf/ringbuf; kill candidates use a small
//  second ring (trace_priority_events).
//
//  Compile:
//    clang -O2 -g -target bpf \
//      -D__TARGET_ARCH_arm64 \
//      -I/usr/include/aarch64-linux-gnu \
//      -c internal/ebpf/bpf/wafio_trace.c \
//      -o internal/ebpf/bpf/wafio_trace.o

#include "wafio_trace.h"

char LICENSE[] SEC("license") = "GPL";

/* ═══════════════════════════════════════════════════════════════════════════
 *  MAPS
 * ═══════════════════════════════════════════════════════════════════════════ */

/* Ring buffer for trace events to userspace (16 MB) */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} trace_events SEC(".maps");

/* An event, then the user strings of it that were unreadable at entry (0: none):
 * the value of trace_scratch and of trace_late_pending. */
struct trace_held {
    struct wafio_event evt;
    union {
        struct {
            __u64 path; /* of filename */
            __u64 args; /* of args */
        };
        char file[TRACE_FILENAME_LEN]; /* of an open: TRACE_EVT_FILE */
    };
};

/* Event preparation must not depend on userspace export capacity. Another task can take
 * the CPU from an fentry or fexit program, so each has an entry of its own. */
#define TRACE_SCRATCH_RAW_SEND       1 /* trace_raw_sendmsg */
#define TRACE_SCRATCH_REFUSED_SEND   2 /* trace_refused_send */
#define TRACE_SCRATCH_REFUSED_CREATE 3 /* trace_refused_create */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct trace_held);
    __uint(max_entries, 4);
} trace_scratch SEC(".maps");

/* Trace configuration (single-entry array, key=0) */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key,   __u32);
    __type(value, struct trace_config);
    __uint(max_entries, 1);
} trace_config_map SEC(".maps");

/* Enforcement rules map: keyed by event_type for O(1) lookup */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key,   __u32);          /* event_type (TRACE_EVENT_*) */
    __type(value, struct trace_enforce_rule);
    __uint(max_entries, MAX_ENFORCE_RULES);
} trace_enforce_map SEC(".maps");

/* Process-bound deferred requests. Private, unpinned, destroyed on agent stop.
 * state 0 pending, 1 claimed, 2 completed. No numeric-PID signal syscall.
 * tgid repeats the key: a preallocated hash element is reused at once after
 * the agent deletes it, so a program still holding the pointer checks the
 * owner before writing (BPF_F_NO_PREALLOC is not an option: tracing programs
 * are refused non-preallocated hash maps on PREEMPT_RT, and trigger a kernel
 * WARN elsewhere before 6.1). */
struct deferred_signal {
    __u64 process_start_ns;
    __u64 expires_ns;
    __u64 state;
    __s32 result;
    __u32 policy_id;
    __u32 tgid;
    __u32 _pad;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct deferred_signal);
    __uint(max_entries, 4096);
} trace_deferred_signals SEC(".maps");

/* Protected processes: TGIDs that no kill path may signal, beyond the
 * built-in pid<=1 / agent guard. Populated and refreshed by the Go
 * TraceManager from its protected-process set (sshd, systemd, containerd, …).
 * Optional ABI: userspace tolerates objects without it. max_entries must
 * match maxProtectedTGIDs in trace_protect.go.
 * The value is the process start time in USER_HZ ticks as /proc/<pid>/stat
 * reports it (start_boottime / 10ms, nsec_to_clock_t): an entry protects only
 * the process it was written for, never an unrelated process that reuses the
 * PID before the next 5 s refresh. Userspace writes a 1-byte flag instead to
 * objects built before this ABI (value size 1).
 *
 * The kernel maintains the map between refreshes too. A process forked
 * by a protected process (or by PID 1) is inserted at sched_process_fork,
 * before it first runs; exec keeps an entry only when the new image is a file
 * listed in trace_protected_images (identified by device, inode and
 * generation, never by name) and the task meets that file's condition; the
 * leader's exit removes it; so does the exit of setuid, setreuid or setresuid
 * that leaves a task without root, unless its image keeps the entry for that
 * task (protect_on_setuid). The refresh
 * reconciles against the map's content and drops what it cannot verify. */
#define TRACE_MAX_PROTECTED 1024
#define TRACE_NSEC_PER_USER_HZ_TICK 10000000ULL
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);   /* tgid */
    __type(value, __u64); /* start time, USER_HZ ticks */
    __uint(max_entries, TRACE_MAX_PROTECTED);
} trace_protected_tgids SEC(".maps");

/* Trusted program images: the files an exec may keep a protected entry for.
 * Written by the TraceManager at every refresh and when a candidate file
 * changes on disk: the files at the trusted paths, the images of the processes
 * it verified, and the systemd-executor file PID 1 holds open. A file is
 * identified as the kernel sees it: the device of its superblock (s_dev), its
 * inode number and its inode generation. A comm or a path never counts, and a
 * copy or a replaced file has another identity.
 * The value says when the entry survives the exec. The flags are alternatives
 * and a value with none of them keeps nothing: ANY (a configured executable
 * path), ROOT (real UID 0: names and root-only paths) and UNIT (the task runs
 * in the systemd unit named in unit, see task_in_unit: the WAF agent and
 * systemd-networkd, which run as service accounts). KEEP_ON_SETUID is not an
 * alternative for exec: only protect_on_setuid reads it (the OpenSSH images),
 * and with it the bits of flags from LOGIN_SHIFT up hold the UID of the account
 * OpenSSH uses before a login, 0 for none.
 * unit is a NUL padded name of at most TRACE_UNIT_NAME_LEN - 2 characters, so
 * a longer name read back from the kernel, which is cut to
 * TRACE_UNIT_NAME_LEN - 1, never equals it.
 * max_entries must match maxProtectedImages, the value layout protectedImage
 * and the flags protectedImage* in trace_protect.go. */
#define TRACE_MAX_PROTECTED_IMAGES 1024
#define TRACE_PROTECTED_IMAGE_ANY 1
#define TRACE_PROTECTED_IMAGE_ROOT 2
#define TRACE_PROTECTED_IMAGE_UNIT 4
#define TRACE_PROTECTED_IMAGE_KEEP_ON_SETUID 8
#define TRACE_PROTECTED_IMAGE_LOGIN_SHIFT 32
#define TRACE_UNIT_NAME_LEN 48
struct protected_image {
    __u64 flags;
    char unit[TRACE_UNIT_NAME_LEN];
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct protected_image_key);
    __type(value, struct protected_image);
    __uint(max_entries, TRACE_MAX_PROTECTED_IMAGES);
} trace_protected_images SEC(".maps");

/* Budget for kernel fork inserts. Slot 0: inserts left. Slot 2: the most it
 * may hold. Userspace writes both at every refresh: slot 0 so inherited
 * entries never take the map above 3/4 of TRACE_MAX_PROTECTED and the
 * refresh's own inserts still fit, slot 2 to the same number. The kernel takes
 * a unit at each fork insert and gives one back when it deletes an entry at
 * exec or exit, up to slot 2, so the budget measures entries now in the map
 * and not forks since the refresh. Both are 0 until the first refresh, with an
 * agent that predates it, and when the exec program is not attached or
 * trace_protected_images is missing: no inheritance, and no unit comes back to
 * raise it. Slot 1: inserts refused (budget spent or map full), read by
 * userspace.
 * Must match protectedBudgetSlot / protectedRefusedSlot / protectedLimitSlot
 * in trace_protect.go. */
#define TRACE_PROTECTED_BUDGET_SLOT 0
#define TRACE_PROTECTED_REFUSED_SLOT 1
#define TRACE_PROTECTED_LIMIT_SLOT 2
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __s64);
    __uint(max_entries, 3);
} trace_protected_budget SEC(".maps");

static __always_inline int is_protected_tgid(__u32 tgid, __u64 start_ns)
{
    __u64 *ticks = bpf_map_lookup_elem(&trace_protected_tgids, &tgid);
    if (!ticks)
        return 0;
    return start_ns / TRACE_NSEC_PER_USER_HZ_TICK == *ticks;
}

static __always_inline void
protected_inherit_refused(void)
{
    __u32 slot = TRACE_PROTECTED_REFUSED_SLOT;
    __s64 *refused = bpf_map_lookup_elem(&trace_protected_budget, &slot);
    if (refused)
        __sync_fetch_and_add(refused, 1);
}

/* Takes one insert from the budget; 0 when it is spent. Read, then an atomic
 * add whose result is unused (BPF_XADD, CPU v1, kernel >= 5.8): CPUs racing on
 * the last unit can overshoot by at most one insert each, which the 1/4
 * headroom absorbs; userspace rewrites the slot at every refresh. */
static __always_inline int
protected_inherit_take(void)
{
    __u32 slot = TRACE_PROTECTED_BUDGET_SLOT;
    __s64 *budget = bpf_map_lookup_elem(&trace_protected_budget, &slot);
    if (!budget || *budget <= 0)
        return 0;
    __sync_fetch_and_add(budget, -1);
    return 1;
}

/* Gives one insert back when the kernel deletes an entry (exec drop, exit) or
 * fails to write one it took, up to the limit userspace wrote. The budget then
 * counts entries in the map, not forks since the refresh: a client that opens
 * and closes connections as fast as sshd forks cannot spend it. The limit
 * keeps the budget at 0 where userspace set 0 (no exec program, no image map),
 * and a deleted entry that userspace counted at the refresh cannot lift it
 * above what the refresh allows. Read, then an atomic add whose result is
 * unused, like protected_inherit_take: CPUs racing at the limit can overshoot
 * by one each, which the 1/4 headroom absorbs. */
static __always_inline void
protected_inherit_give(void)
{
    __u32 slot = TRACE_PROTECTED_BUDGET_SLOT, limit_slot = TRACE_PROTECTED_LIMIT_SLOT;
    __s64 *budget = bpf_map_lookup_elem(&trace_protected_budget, &slot);
    __s64 *limit = bpf_map_lookup_elem(&trace_protected_budget, &limit_slot);
    if (!budget || !limit || *budget >= *limit)
        return;
    __sync_fetch_and_add(budget, 1);
}

/* PID 1 is guarded by number, so its children count too. */
static __always_inline int
protected_parent(struct task_struct *parent)
{
    __u32 tgid = BPF_CORE_READ(parent, tgid);
    if (tgid == 1)
        return 1;
    struct task_struct *leader = BPF_CORE_READ(parent, group_leader);
    return is_protected_tgid(tgid, BPF_CORE_READ(leader, start_boottime));
}

/* Writes the entry of a process of a protected parent. Inserts are bounded by
 * trace_protected_budget; a refused insert only delays the kernel protection to
 * the next refresh. task is the leader of the process. */
static __always_inline void
protect_inherit(__u32 tgid, struct task_struct *task)
{
    if (!protected_inherit_take()) {
        protected_inherit_refused();
        return;
    }
    __u64 ticks = BPF_CORE_READ(task, start_boottime) / TRACE_NSEC_PER_USER_HZ_TICK;
    if (bpf_map_update_elem(&trace_protected_tgids, &tgid, &ticks, BPF_ANY)) {
        protected_inherit_give();
        protected_inherit_refused();
    }
}

/* A child forked by a protected process runs that process's verified
 * image until it execs or gives up root (the OpenSSH images keep the entry
 * through that), so it is protected from its first instruction instead of
 * after the next 5 s refresh (sshd's per-connection child, sshd-session's
 * pre-auth child). A new thread shares the parent's TGID and needs no entry.
 * Called at sched_process_fork, before the child is woken. */
static __always_inline void
protect_forked_child(struct task_struct *parent, struct task_struct *child)
{
    __u32 child_pid = BPF_CORE_READ(child, pid);
    __u32 child_tgid = BPF_CORE_READ(child, tgid);
    if (child_pid != child_tgid || !protected_parent(parent))
        return;
    protect_inherit(child_tgid, child);
}

/* The identity of the file the task now runs: mm->exe_file, which
 * /proc/<pid>/exe shows (the interpreter for a script). The kernel sets it
 * before sched_process_exec fires. One hop at a time, so a failed read leaves
 * zeros and nothing in trace_protected_images matches. */
static __always_inline void
exec_image_key(struct task_struct *task, struct protected_image_key *key)
{
    struct mm_struct *mm = BPF_CORE_READ(task, mm);
    struct file *exe = BPF_CORE_READ(mm, exe_file);
    struct inode *inode = BPF_CORE_READ(exe, f_inode);
    struct super_block *sb = BPF_CORE_READ(inode, i_sb);
    key->ino = BPF_CORE_READ(inode, i_ino);
    key->dev = BPF_CORE_READ(sb, s_dev);
    key->gen = BPF_CORE_READ(inode, i_generation);
}

/* The name of a cgroup directory (its kernfs node) in buf, zero padded to
 * TRACE_UNIT_NAME_LEN bytes; a longer name is cut to TRACE_UNIT_NAME_LEN - 1
 * bytes. -1 when a read fails. Newer kernels read kernfs_node.name under RCU
 * (the field keeps its name; the 6.17 BTF still types it const char *), and a
 * BPF program runs inside an RCU read-side section, so the same read works. */
static __always_inline int
cgroup_dir_name(struct cgroup *cgrp, __u64 *buf)
{
    if (!cgrp)
        return -1;
    struct kernfs_node *kn = BPF_CORE_READ(cgrp, kn);
    if (!kn || !bpf_core_field_exists(kn->name))
        return -1;
    const char *name = BPF_CORE_READ(kn, name);
    if (!name)
        return -1;
    buf[0] = 0; buf[1] = 0; buf[2] = 0; buf[3] = 0; buf[4] = 0; buf[5] = 0;
    if (bpf_probe_read_kernel_str(buf, TRACE_UNIT_NAME_LEN, name) <= 0)
        return -1;
    return 0;
}

/* Whether the task runs in /system.slice/<unit>: its cgroup of the default
 * hierarchy is at level 2, named unit, under a cgroup named system.slice.
 * systemd gives each start of a unit a new cgroup, so the cgroup ID is not
 * known before the first exec, but only root can create a directory in
 * system.slice, and the names are the ones the userspace check compares in
 * /proc/<pid>/cgroup. A host without the unified hierarchy (cgroup v1 only)
 * has its default hierarchy empty: level 0, no match. Every read is one hop,
 * and a field this kernel lacks, a failed read or a name that is too long
 * reads as no match, so the entry is dropped. The parent comes from
 * cgroup->self.parent: kernfs_node.parent is named __parent from Linux 6.15. */
static __always_inline int
task_in_unit(struct task_struct *task, const char *unit)
{
    struct css_set *cset;
    struct cgroup *cgrp, *parent;
    struct cgroup_subsys_state *css;
    __u64 name[TRACE_UNIT_NAME_LEN / 8];
    const __u64 *want = (const __u64 *)unit;
    const char *slice = (const char *)name;

    if (!unit[0] || !bpf_core_field_exists(task->cgroups))
        return 0;
    cset = BPF_CORE_READ(task, cgroups);
    if (!cset || !bpf_core_field_exists(cset->dfl_cgrp))
        return 0;
    cgrp = BPF_CORE_READ(cset, dfl_cgrp);
    if (!cgrp || !bpf_core_field_exists(cgrp->level) || !bpf_core_field_exists(cgrp->kn) ||
        !bpf_core_field_exists(cgrp->self.parent))
        return 0;
    if (BPF_CORE_READ(cgrp, level) != 2 || cgroup_dir_name(cgrp, name))
        return 0;
    if (name[0] != want[0] || name[1] != want[1] || name[2] != want[2] ||
        name[3] != want[3] || name[4] != want[4] || name[5] != want[5])
        return 0;
    css = BPF_CORE_READ(cgrp, self.parent);
    if (!css || !bpf_core_field_exists(css->cgroup))
        return 0;
    parent = BPF_CORE_READ(css, cgroup);
    if (cgroup_dir_name(parent, name))
        return 0;
    return slice[0] == 's' && slice[1] == 'y' && slice[2] == 's' && slice[3] == 't' &&
           slice[4] == 'e' && slice[5] == 'm' && slice[6] == '.' && slice[7] == 's' &&
           slice[8] == 'l' && slice[9] == 'i' && slice[10] == 'c' && slice[11] == 'e' &&
           slice[12] == 0;
}

/* Whether an exec of this image keeps the entry: any of the alternatives the
 * value lists holds. A value without a flag keeps nothing. */
static __always_inline int
protected_image_keeps(const struct protected_image *image, struct task_struct *task)
{
    __u64 flags = image->flags;
    if (flags & TRACE_PROTECTED_IMAGE_ANY)
        return 1;
    if ((flags & TRACE_PROTECTED_IMAGE_ROOT) && (__u32)bpf_get_current_uid_gid() == 0)
        return 1;
    if ((flags & TRACE_PROTECTED_IMAGE_UNIT) && task_in_unit(task, image->unit))
        return 1;
    return 0;
}

/* exec replaces the image the protection was granted for. The entry is kept
 * only when the new image is listed in trace_protected_images and the task
 * meets the condition of that value (root, or the unit of the WAF agent and
 * systemd-networkd). Anything else loses the protection it inherited at
 * fork: the user's shell after sshd-session, a service binary after PID 1,
 * a fake that only carries a protected name, the genuine binary run outside
 * its unit. The listed images include the systemd-executor file PID 1's child
 * runs as /proc/self/fd/<n> (systemd 255 and later), so the exec of the
 * service binary decides next. An empty map drops every entry. A deleted entry
 * gives its budget unit back.
 *
 * A kernel can leave out a run of the fork program. A process without an entry
 * therefore gets one here when its parent is protected and the new image would
 * have kept the entry that fork gives. A child that never execs stays without
 * until the next refresh. Called at sched_process_exec, after the kernel set
 * the new image and before it returns to user space. */
static __always_inline void
protect_on_exec(void)
{
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    struct task_struct *task = (void *)bpf_get_current_task();
    int marked = bpf_map_lookup_elem(&trace_protected_tgids, &tgid) != NULL;
    if (!marked && !protected_parent(BPF_CORE_READ(task, real_parent)))
        return;
    struct protected_image_key key = {};
    exec_image_key(task, &key);
    struct protected_image *image = bpf_map_lookup_elem(&trace_protected_images, &key);
    int keeps = image && protected_image_keeps(image, task);
    if (keeps == marked)
        return;
    if (keeps)
        protect_inherit(tgid, task);
    else if (bpf_map_delete_elem(&trace_protected_tgids, &tgid) == 0)
        protected_inherit_give();
}

/* A task that gives up root without an exec still runs the image its entry
 * was granted for. At the exit of setuid, setreuid and setresuid the entry
 * stays only when that image keeps it for this task, as exec decides (a
 * configured path, the unit of the WAF agent), or lists KEEP_ON_SETUID. The
 * OpenSSH images call setgid(0), setuid(0) and then seteuid(0), a setresuid,
 * right after their own switch to check that root cannot come back, and the
 * rules that downgrade those events need the mark. So KEEP_ON_SETUID ends at a
 * refused setresuid, except for the account OpenSSH uses before a login, which
 * goes on to call prctl. A root-only image loses the entry, as an nginx worker
 * does, and the budget unit comes back. A child of PID 1 is left to its exec:
 * systemd switches to User= right before it. A real UID that is still 0
 * changes nothing. */
static __always_inline void
protect_on_setuid(int refused_resuid)
{
    if ((__u32)bpf_get_current_uid_gid() == 0)
        return;
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    if (!bpf_map_lookup_elem(&trace_protected_tgids, &tgid))
        return;
    struct task_struct *task = (void *)bpf_get_current_task();
    struct task_struct *parent = BPF_CORE_READ(task, real_parent);
    if (BPF_CORE_READ(parent, tgid) == 1)
        return;
    struct protected_image_key key = {};
    exec_image_key(task, &key);
    struct protected_image *image = bpf_map_lookup_elem(&trace_protected_images, &key);
    if (image && (protected_image_keeps(image, task) ||
                  ((image->flags & TRACE_PROTECTED_IMAGE_KEEP_ON_SETUID) &&
                   (!refused_resuid || (__u32)bpf_get_current_uid_gid() ==
                                           image->flags >> TRACE_PROTECTED_IMAGE_LOGIN_SHIFT))))
        return;
    if (bpf_map_delete_elem(&trace_protected_tgids, &tgid) == 0)
        protected_inherit_give();
}

/* The process is gone; drop its entry so a burst of short-lived
 * protected children (one per SSH connection) cannot fill the map between
 * refreshes, and give its budget unit back. Only the exit of the whole thread
 * group ends the entry, not the leader's own exit (pthread_exit from main, or
 * the old leader reaped by a non-leader thread's exec), and only an entry
 * written for this very process (leader start time). do_exit decrements
 * signal->live before trace_sched_process_exit, so 0 here means no thread of
 * the group is left. Called at sched_process_exit. */
static __always_inline void
protect_on_exit(void)
{
    struct task_struct *task = (void *)bpf_get_current_task();
    struct signal_struct *signal = BPF_CORE_READ(task, signal);
    if (BPF_CORE_READ(signal, live.counter) != 0)
        return;
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    if (is_protected_tgid(tgid, BPF_CORE_READ(leader, start_boottime)) &&
        bpf_map_delete_elem(&trace_protected_tgids, &tgid) == 0)
        protected_inherit_give();
}

/* Per-event-type counters for statistics */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key,   __u32);
    __type(value, __u64);
    __uint(max_entries, 32); /* indexes 0..TRACE_EVENT_MAX */
} trace_stats SEC(".maps");

/* Kill candidates get their own small ring (1 MB, ~700 events), so a
 * flood that fills trace_events cannot drop the event a userspace Kill policy
 * waits for. Optional ABI: agents without it read trace_events only, and an
 * agent tolerates objects without these three maps. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} trace_priority_events SEC(".maps");

/* Per event type: see struct trace_priority_rule (wafio_trace.h). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key,   __u32);
    __type(value, struct trace_priority_rule);
    __uint(max_entries, 32); /* indexes 0..TRACE_EVENT_MAX */
} trace_priority_rules SEC(".maps");

/* TRACE_PRIO_* counters (wafio_trace.h). */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key,   __u32);
    __type(value, __u64);
    __uint(max_entries, TRACE_PRIO_STATS);
} trace_priority_stats SEC(".maps");

/* struct trace_priority_ctl (wafio_trace.h): reader attached, name count. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key,   __u32);
    __type(value, struct trace_priority_ctl);
    __uint(max_entries, 1);
} trace_priority_ctl SEC(".maps");

/* Per event type: events shed for shared-ring headroom (trace_shed_count). */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key,   __u32);
    __type(value, __u64);
    __uint(max_entries, 32); /* indexes 0..TRACE_EVENT_MAX */
} trace_shed_stats SEC(".maps");

/* Final path components of the filename terms of Kill policies on openat
 * (hashed, see trace_final_name_hash); value 1 or TRACE_NAME_RELATIVE. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key,   __u64);
    __type(value, __u8);
    __uint(max_entries, 256);
} trace_priority_names SEC(".maps");

/* struct trace_kill_opens (wafio_trace.h). No entry: every open may be killed for. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH); /* an update replaces the value whole */
    __type(key,   __u32);
    __type(value, struct trace_kill_opens);
    __uint(max_entries, 1);
} trace_kill_opens SEC(".maps");

/* Path components that keep an openat from being shed (trace_open_keep):
 * key hashed like trace_priority_names, value TRACE_KEEP_* bits. Written by
 * the agent; its presence also tells the agent the object never sheds what
 * the map names. Optional: an agent tolerates objects without it. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key,   __u64);
    __type(value, __u8);
    __uint(max_entries, 1024);
} trace_keep_names SEC(".maps");

/* Open events wait here for the result of their syscall: key = pid_tgid of the
 * thread inside the open (one open at a time), value = the open's event, with
 * the open's kind (TRACE_OPEN_KIND_*) in aux. The exit probes export it with
 * ret_val set. A full map is not an error: the open then leaves at entry
 * without a result (trace_open_submit). Sized for the threads inside an open at
 * once, a few per CPU plus the blocked ones. Any user can hold entries by
 * blocking in the open of a FIFO: that costs the other opens their result
 * (TRACE_OPEN_NO_FULL) and, for an open whose path sits on a page the thread
 * never touched, its path: it leaves empty, marked TRACE_EVT_PATH_LATE. */
#define TRACE_OPEN_PENDING_MAX 2048
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key,   __u64);
    __type(value, struct trace_held);
    __uint(max_entries, TRACE_OPEN_PENDING_MAX);
} trace_open_pending SEC(".maps");

/* struct trace_open_ctl (wafio_trace.h). Optional: an agent tolerates objects
 * without it. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key,   __u32);
    __type(value, struct trace_open_ctl);
    __uint(max_entries, 1);
} trace_open_ctl SEC(".maps");

/* TRACE_OPEN_* counters (wafio_trace.h). */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key,   __u32);
    __type(value, __u64);
    __uint(max_entries, TRACE_OPEN_STATS);
} trace_open_stats SEC(".maps");

/* Exec, unlink, rename, chmod and chown events whose path was unreadable at
 * entry, until the exit probe reads it again (trace_late_hold): key = pid_tgid.
 * Apart from trace_open_pending, which blocked opens can fill. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key,   __u64);
    __type(value, struct trace_held);
    __uint(max_entries, 256);
} trace_late_pending SEC(".maps");

/* Events of one source in the current second (trace_rate_over). */
struct trace_rate_key {
    __u64 cgroup_id;
    __u32 uid;
    __u32 _pad;
};
struct trace_rate {
    __u64 since_ns;
    __u64 events;
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key,   struct trace_rate_key);
    __type(value, struct trace_rate);
    __uint(max_entries, 4096);
} trace_rates SEC(".maps");

/* tgid -> its addressed sends in the current second. Not in trace_rates: many
 * short processes would push the users out of it. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key,   __u32);
    __type(value, struct trace_rate);
    __uint(max_entries, 1024);
} trace_send_rates SEC(".maps");

/* The connect, the accept4 or the sendto with an address that a thread is in, from its
 * entry probe to the function of the protocol. The probe there leaves out this one call,
 * which has its event, and records all else that arrives, as from io_uring. Threads whose
 * IDs share a slot at that moment cost one more event: a mark counts only in the call it
 * names, as they can leave one of the other's call. A sendto or an accept4 that ends before
 * that function leaves its mark to the next one of the thread. TRACE_NR_CONNECTS is the mark
 * of a connect that trace_socket_connect recorded, for trace_tcp_connect. */
struct trace_called {
    __u64 thread;
    __u64 nr;
    __u64 to[3];
};
#define TRACE_CALLED_SLOTS 4096
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key,   __u32);
    __type(value, struct trace_called);
    __uint(max_entries, TRACE_CALLED_SLOTS);
} trace_called SEC(".maps");

/* tgid -> start time and exec count of a process already reported for a 32-bit or x32 call. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key,   __u32);
    __type(value, __u64);
    __uint(max_entries, 4096);
} trace_abi32_seen SEC(".maps");

/* Plain loads and stores only. __sync_val_compare_and_swap and
 * __sync_lock_test_and_set compile to BPF cmpxchg/xchg at every -mcpu, which
 * the verifier accepts only from Linux 5.12; inlined into every program, they
 * made 5.8-5.11 reject the whole trace collection. Without a compare-and-swap
 * two threads of the target can pass the state check at the same instant:
 * both run the same identity and expiry checks and signal the same verified
 * process, and SIGKILL twice is SIGKILL once. The result is stored before
 * state 2; the agent pre-fills result with TRACE_DEFERRED_PENDING and waits
 * while it is still there, since a weakly ordered CPU (arm64) may expose the
 * state store first. */
#define TRACE_DEFERRED_PENDING 1 /* never a helper result (0 or -errno) */
#define TRACE_WRITE_ONCE(x, v) (*(volatile __typeof__(x) *)&(x) = (v))

static __always_inline void check_deferred_signal(struct trace_config *cfg) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (pid <= 1 || pid == cfg->agent_pid) return;
    struct deferred_signal *request = bpf_map_lookup_elem(&trace_deferred_signals, &pid);
    if (!request || request->state || request->tgid != pid) return;
    __u64 want_start = request->process_start_ns;
    __u64 want_exp = request->expires_ns;
    TRACE_WRITE_ONCE(request->state, 1); /* claim, best effort (see above) */
    struct task_struct *task = (void *)bpf_get_current_task();
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    __u64 start = BPF_CORE_READ(leader, start_boottime);
    __s32 result;
    if (is_protected_tgid(pid, start))
        result = -1; /* protected process: never signalled */
    else if (!start || start != want_start)
        result = -3; /* identity mismatch / process exited */
    else if (bpf_ktime_get_ns() >= want_exp)
        result = -110; /* expired */
    else
        result = bpf_send_signal(9);
    /* Completed and deleted by another thread, then reused for another
     * request meanwhile: not ours to complete. */
    if (request->tgid != pid || request->expires_ns != want_exp) return;
    TRACE_WRITE_ONCE(request->result, result);
    TRACE_WRITE_ONCE(request->state, 2);
}

/* ═══════════════════════════════════════════════════════════════════════════
 *  HELPERS
 * ═══════════════════════════════════════════════════════════════════════════ */

/* Check if tracing is enabled and this event type is allowed. */
static __always_inline int should_trace(__u32 event_type, __u32 severity)
{
    __u32 key = 0;
    struct trace_config *cfg = bpf_map_lookup_elem(&trace_config_map, &key);
    if (!cfg)
        return 0;
    check_deferred_signal(cfg);
    struct trace_enforce_rule *rule = bpf_map_lookup_elem(&trace_enforce_map, &event_type);
    int enforcing = rule && rule->enabled;
    if (!enforcing && (!cfg->enabled ||
        (event_type <= 32 && !(cfg->event_mask_lo & (1u << (event_type - 1))))))
        return 0;
    /* Severity can rise while decoding arguments; filter only after decoding. */

    /* Check PID filter (suppress agent's own events) */
    if (cfg->filter_own_pid) {
        __u64 pid_tgid = bpf_get_current_pid_tgid();
        __u32 tgid = pid_tgid >> 32;
        if (tgid == cfg->agent_pid)
            return 0;
    }

    return 1;
}

#define TRACE_PF_IO_WORKER 0x10

/* Clear an event and fill its process context. */
static __always_inline void init_event(struct wafio_event *evt, __u32 event_type, __u32 severity)
{
    /* Zero ONLY the fields not unconditionally written below. A whole-struct
     * memset (1432B) inside this __always_inline helper makes clang emit an
     * unsupported memset() library call in high-register-pressure callers;
     * small field-scoped clears inline as plain stores everywhere. String
     * fields need no clearing: comm/parent/grandparent use NUL-padding
     * helpers, args are written by bpf_probe_read_user_str (and the unused
     * argv slots are covered by the args clear below). filename gets its
     * leading NUL: only file, exec, clone, mount and memfd events write it,
     * and trace_scratch is a per-CPU buffer reused by every event, so a
     * network or credential event would otherwise carry the path the
     * previous event on that CPU opened (a sendto "reading" /etc/shadow
     * matched path rules and escalated). Readers stop at the
     * first NUL. */
    evt->filename[0] = 0;
    __builtin_memset(evt->args, 0, sizeof(evt->args));
    __builtin_memset(evt->addr, 0, sizeof(evt->addr));
    evt->flags = 0;
    evt->ret_val = 0;
    evt->detail = 0;
    evt->port = 0;
    evt->addr_family = 0;
    evt->action = 0;
    evt->policy_id = 0;
    evt->signal_result = 0;
    evt->signal_attempted = 0;
    evt->process_start_ns = 0;

    evt->event_type  = event_type;
    evt->severity    = severity;
    evt->timestamp_ns = bpf_ktime_get_ns();

    /* Process identity */
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    evt->pid = pid_tgid >> 32;
    evt->tid = (__u32)pid_tgid;

    __u64 uid_gid = bpf_get_current_uid_gid();
    evt->uid = (__u32)uid_gid;
    evt->gid = uid_gid >> 32;

    bpf_get_current_comm(&evt->comm, sizeof(evt->comm));
    evt->cgroup_id = bpf_get_current_cgroup_id();

    /* Get parent PID via task_struct CO-RE access */
    struct task_struct *task = (void *)bpf_get_current_task();
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    evt->process_start_ns = BPF_CORE_READ(leader, start_boottime);
    /* The kernel names a worker of io_uring iou-wrk-<id>. The work is the program's. */
    if (BPF_CORE_READ(task, flags) & TRACE_PF_IO_WORKER)
        BPF_CORE_READ_STR_INTO(&evt->comm, leader, comm);

    /* Identity decided in-kernel at event time, so neither a renamed
     * comm nor an exec before userspace reads the event can forge it. */
    evt->proc_flags = (evt->pid == 1 || is_protected_tgid(evt->pid, evt->process_start_ns))
                          ? TRACE_PROC_PROTECTED : 0;
    evt->aux = 0;
    /* The program too, so what userspace reads of the process later can be checked. */
    exec_image_key(task, &evt->image);
    evt->mnt_ns = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);

    struct task_struct *parent = BPF_CORE_READ(task, real_parent);
    evt->ppid = BPF_CORE_READ(parent, tgid);

    /* Capture process lineage (parent + grandparent comm) for context-aware detection */
    BPF_CORE_READ_STR_INTO(&evt->parent_comm, parent, comm);
    struct task_struct *gp = BPF_CORE_READ(parent, real_parent);
    BPF_CORE_READ_STR_INTO(&evt->grandparent_comm, gp, comm);
}

/* The scratch event of this CPU, initialised. */
static __always_inline struct wafio_event *
new_event(__u32 event_type, __u32 severity)
{
    __u32 key = 0;
    struct wafio_event *evt = bpf_map_lookup_elem(&trace_scratch, &key);
    if (evt)
        init_event(evt, event_type, severity);
    return evt;
}

/* Increment per-event-type counter. */
static __always_inline void bump_stat(__u32 event_type)
{
    __u64 *cnt = bpf_map_lookup_elem(&trace_stats, &event_type);
    if (cnt)
        __sync_fetch_and_add(cnt, 1);
}

/* Swap bytes for a 16-bit value (network-to-host). */
static __always_inline __u16 trace_ntohs(__u16 v)
{
    return (v >> 8) | (v << 8);
}

/* ── Enforcement: check policy and optionally kill the process ────────────
 *  Called AFTER event is fully populated but BEFORE bpf_ringbuf_submit().
 *  Looks up the enforcement rule for this event_type, checks severity
 *  threshold, and applies the configured action (ALERT / KILL).
 *  On KILL: sends SIGKILL via bpf_send_signal(). Signal acceptance is not observed process exit.
 *  pid<=1, the agent and trace_protected_tgids entries are refused (-1).
 * ──────────────────────────────────────────────────────────────────────── */
static __always_inline void enforce_check(struct wafio_event *evt)
{
    struct trace_enforce_rule *rule;
    __u32 key = evt->event_type;

    rule = bpf_map_lookup_elem(&trace_enforce_map, &key);
    if (!rule || !rule->enabled)
        return;

    /* Check severity threshold */
    if (evt->severity < rule->min_severity)
        return;

    /* A policy covers the calls its event type stood for when it was made. */
    if (evt->proc_flags >> TRACE_EVT_CALL_SHIFT)
        return;

    /* Record the enforcement action in the event */
    evt->action    = rule->action;
    evt->policy_id = rule->policy_id;

    /* Execute the action */
    if (rule->action == TRACE_ACTION_KILL) {
        __u32 zero = 0;
        struct trace_config *cfg = bpf_map_lookup_elem(&trace_config_map, &zero);
        evt->signal_attempted = 1;
        if (evt->pid <= 1 || (cfg && evt->pid == cfg->agent_pid) ||
            is_protected_tgid(evt->pid, evt->process_start_ns))
            evt->signal_result = -1; /* refused: protected target */
        else
            evt->signal_result = bpf_send_signal(9); /* acceptance is not observed exit */
    }
}

/* Bump a TRACE_PRIO_* counter. */
static __always_inline void trace_prio_stat(__u32 idx)
{
    __u64 *cnt = bpf_map_lookup_elem(&trace_priority_stats, &idx);
    if (cnt)
        __sync_fetch_and_add(cnt, 1);
}

/* The agent's priority-ring control word, or NULL. */
static __always_inline struct trace_priority_ctl *trace_prio_ctl(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&trace_priority_ctl, &zero);
}

/* The calls that no Kill policy kills for: ordinary programs make them, tkill names a
 * thread that can be the caller's own, and a file that the kernel opened by itself is no
 * act of the program (alertOnlyCalls in the agent). */
static __always_inline int trace_call_alert_only(__u32 call)
{
    return call == TRACE_CALL_DUP2 || call == TRACE_CALL_MMAP ||
           call == TRACE_CALL_TKILL || call == TRACE_CALL_ABI32 ||
           call == TRACE_CALL_UNASKED;
}

/* An event is a kill candidate when the kernel already killed for it
 * (keep that record), or when an enabled userspace Kill policy could select
 * its type at its severity (trace_priority_rules, written by the agent).
 * Never while no agent reads the priority ring (ctl.attached unset). */
static __always_inline int trace_is_kill_candidate(const struct wafio_event *evt)
{
    struct trace_priority_ctl *ctl = trace_prio_ctl();
    if (!ctl || !ctl->attached)
        return 0;
    if (evt->action == TRACE_ACTION_KILL)
        return 1;
    __u32 type = evt->event_type, call = evt->proc_flags >> TRACE_EVT_CALL_SHIFT;
    struct trace_priority_rule *rule = bpf_map_lookup_elem(&trace_priority_rules, &type);
    if (!rule || !rule->enabled || evt->severity < rule->min_severity)
        return 0;
    return !call || (rule->enabled == TRACE_PRIO_RULE_FULL && !trace_call_alert_only(call) &&
                     !(evt->proc_flags & TRACE_EVT_DETECT_ONLY));
}

/* One FNV-1a 64 step over a path byte, ASCII lowercased (MatchFilename
 * compares case-insensitively); the agent hashes names the same way. */
static __always_inline __u64 trace_name_hash_byte(__u64 h, __u8 c)
{
    __u32 n = (__u32)c - 'A'; /* no branch: each one doubles the paths of the verifier */
    c |= ((n - 26) & ~n) >> 31 << 5;
    return (h ^ c) * TRACE_FNV64_PRIME;
}

/* The kernel raises openat severity on an exact path only; the agent
 * cleans and resolves the path first (/etc/./shadow, "shadow" from /etc,
 * /etc/./sudoers.d/x) and may raise it to the level a Kill policy waits for.
 * trace_priority_names lists the last component of each filename term of such
 * a policy. An openat is a candidate at any kernel severity when its final
 * component is listed, or - opened for writing (O_WRONLY, O_RDWR, O_TRUNC) -
 * when any component is: a directory term (/etc/sudoers.d/, /proc/, /sys/)
 * gets a raised severity only for a write, and a read under /proc must not
 * crowd the ring. Only listed names route: a flood has to use them. The
 * nonempty flag (not a length) keeps the verifier's states per iteration
 * bounded. */
static __always_inline int trace_open_name_candidate(const struct wafio_event *evt)
{
    struct trace_priority_ctl *ctl = trace_prio_ctl();
    if (!ctl || !ctl->attached || !ctl->open_names)
        return 0;
    if (evt->proc_flags & TRACE_EVT_PATH_CUT)
        return 1; /* the names below end where the copy does */
    int modifies = (evt->flags & 3) || (evt->flags & 01000);
    __u64 h = TRACE_FNV64_OFFSET;
    int nonempty = 0;
#pragma clang loop unroll(disable)
    for (__u32 i = 0; i < TRACE_FILENAME_LEN; i++) {
        __u8 c = evt->filename[i];
        if (!c)
            break;
        if (c != '/') {
            h = trace_name_hash_byte(h, c);
            nonempty = 1;
            continue;
        }
        if (modifies && nonempty && bpf_map_lookup_elem(&trace_priority_names, &h))
            return 1;
        h = TRACE_FNV64_OFFSET;
        nonempty = 0;
    }
    __u8 *listed = nonempty ? bpf_map_lookup_elem(&trace_priority_names, &h) : 0;
    /* An absolute open that stays off this ring keeps its result. */
    return listed && !(*listed == TRACE_NAME_RELATIVE && evt->filename[0] == '/') &&
           (modifies || *listed != TRACE_NAME_WRITE);
}

/* Whether the component that ends before path byte i > 0 (c, a '/' or the NUL) is one
 * that cleaning the path changes: empty ("//", a trailing '/', not the root alone),
 * "." or "..". */
static __always_inline int trace_path_odd(const struct wafio_event *evt, __u32 i, __u8 c)
{
    __u8 p1 = evt->filename[i - 1];
    if (p1 == '/')
        return c || i > 1;
    return p1 == '.' && (i == 1 || evt->filename[i - 2] == '/' ||
                         (evt->filename[i - 2] == '.' &&
                          (i == 2 || evt->filename[i - 3] == '/')));
}

/* Shed exemption of an openat, asked only when the event would be shed (so a
 * ring the reader keeps up with pays nothing for it): 1 = export it anyway,
 * because the agent or ingest may raise it after the ring.
 *  - a relative path opened for writing (O_WRONLY, O_RDWR, O_TRUNC): the
 *    agent resolves it against the CWD or dirfd (/etc/sudoers.d, /proc);
 *  - an absolute path that filepath.Clean changes ("//", "/./", "/../", a
 *    trailing "/", "/." or "/.."): the agent cleans it and re-derives the
 *    severity (/etc//shadow, /tmp/../etc/sudoers.d/x);
 *  - a path that could not be read, or whose end did not fit;
 *  - a component in trace_keep_names (agent-written: credential, auth and
 *    persistence names, the filename terms of Kill/Alert/Simulate policies):
 *    any entry keeps a write that has it as any component, TRACE_KEEP_NAME
 *    a read whose final component it is, TRACE_KEEP_DIR any read below it.
 * Verifier cost: the loop carries only the running hash. Each component end
 * re-reads the bytes before it and the open flags instead of keeping flags or
 * a state machine in registers, so every iteration has about one state (a
 * flag carried across iterations multiplied the open programs' processed
 * instructions twentyfold). */
static __always_inline int trace_open_keep(const struct wafio_event *evt)
{
    if (evt->filename[0] != '/' && ((evt->flags & 3) || (evt->flags & 01000)))
        return 1;
    if (!evt->filename[0] || (evt->proc_flags & TRACE_EVT_PATH_CUT))
        return 1; /* the path, or the end of it, is not known here */
    __u64 h = TRACE_FNV64_OFFSET;
#pragma clang loop unroll(disable)
    for (__u32 i = 0; i < TRACE_FILENAME_LEN; i++) {
        __u8 c = evt->filename[i];
        if (c && c != '/') {
            h = trace_name_hash_byte(h, c);
            continue;
        }
        /* A component ends at i (a '/' or the NUL). */
        if (i > 0) {
            if (trace_path_odd(evt, i, c) && evt->filename[0] == '/')
                return 1;
            if (evt->filename[i - 1] != '/') {
                __u8 *v = bpf_map_lookup_elem(&trace_keep_names, &h);
                if (v && ((evt->flags & 3) || (evt->flags & 01000) ||
                          (*v & TRACE_KEEP_DIR) || (!c && (*v & TRACE_KEEP_NAME))))
                    return 1;
            }
        }
        if (!c)
            return 0;
        h = TRACE_FNV64_OFFSET;
    }
    return 0;
}

/* The two scans of the scratch event as functions of their own: the verifier walks
 * each loop once per program, not once per state of the caller. */
__noinline int trace_open_scan_candidate(void)
{
    __u32 zero = 0;
    struct trace_held *held = bpf_map_lookup_elem(&trace_scratch, &zero);
    return held && trace_open_name_candidate(&held->evt);
}

__noinline int trace_open_scan_keep(void)
{
    __u32 zero = 0;
    struct trace_held *held = bpf_map_lookup_elem(&trace_scratch, &zero);
    return !held || trace_open_keep(&held->evt);
}

/* 0: no enabled Kill policy can match the open in the scratch buffer: not one by this
 * process name and user, or, for a path that reads as the agent will read it, not at
 * this severity or with this path. Every test is one the agent's match makes too, or a
 * looser one. */
__noinline int trace_open_kill_match(void)
{
    __u32 zero = 0;
    struct trace_held *held = bpf_map_lookup_elem(&trace_scratch, &zero);
    struct trace_kill_opens *k = bpf_map_lookup_elem(&trace_kill_opens, &zero);
    if (!held || !k || k->all)
        return 1;
    const struct wafio_event *evt = &held->evt;
    __u64 state = 0, names = 0, paths = 0;
#pragma clang loop unroll(disable)
    for (__u32 i = 0; i < sizeof(evt->comm); i++) {
        __u8 c = evt->comm[i];
        if (!c)
            break;
        if (c & 0x80)
            return 1; /* the agent lower-cases it as text, not byte by byte */
        state = ((state << 1) | k->comm_starts) & k->comm_table[c];
        names |= state;
    }
    /* The agent cleans and resolves every other path before it matches it. */
    int known = evt->filename[0] == '/' && !(evt->proc_flags & TRACE_EVT_PATH_CUT);
    state = 0;
#pragma clang loop unroll(disable)
    for (__u32 i = 0; known && i < TRACE_FILENAME_LEN; i++) {
        __u8 c = evt->filename[i];
        if ((c & 0x80) || ((!c || c == '/') && i > 0 && trace_path_odd(evt, i, c)))
            known = 0;
        if (!c)
            break;
        state = ((state << 1) | k->path_starts) & k->path_table[c];
        paths |= state;
    }
#pragma clang loop unroll(disable)
    for (__u32 i = 0; i < TRACE_KILL_SLOTS; i++) {
        const struct trace_kill_slot *s = &k->slots[i];
        if (!(s->flags & TRACE_KILL_USED))
            break;
        if (((s->flags & TRACE_KILL_UID) && s->uid != evt->uid) || (s->comm_ends && !(s->comm_ends & names)))
            continue;
        if (known && !(s->flags & TRACE_KILL_FULL) &&
            (evt->severity < s->min_severity || (s->path_ends && !(s->path_ends & paths))))
            continue;
        return 1;
    }
    return 0;
}

/* Shared-ring headroom (wafio_trace.h, TRACE_SHED_*): 1 = this event may be
 * shed at the ring's current fill. Only a monitor event below MEDIUM that is
 * not a credential change (the caller also rules out kill candidates and,
 * for openat, what trace_open_keep keeps); below 6/8 fill nothing is shed,
 * so an idle or keeping-up reader sees every event. */
static __always_inline int trace_shed_wanted(const struct wafio_event *evt)
{
    if (evt->severity >= SEV_MEDIUM || evt->action != TRACE_ACTION_MONITOR)
        return 0;
    __u32 type = evt->event_type;
    if (type < 32 && (TRACE_SHED_KEEP_TYPES & (1u << type)))
        return 0;
    __u64 size = bpf_ringbuf_query(&trace_events, BPF_RB_RING_SIZE);
    __u64 used = bpf_ringbuf_query(&trace_events, BPF_RB_AVAIL_DATA);
    if (!size || used * 8 < size * TRACE_SHED_NOISE_EIGHTHS)
        return 0;
    if (used * 8 < size * TRACE_SHED_ALL_EIGHTHS &&
        !(type < 32 && (TRACE_NOISE_TYPES & (1u << type))))
        return 0;
    return 1;
}

/* Count a shed event in trace_shed_stats (per event type). */
static __always_inline void trace_shed_count(__u32 type)
{
    __u64 *cnt = bpf_map_lookup_elem(&trace_shed_stats, &type);
    if (cnt)
        __sync_fetch_and_add(cnt, 1);
}

/* Whether source k of a rate map sent more than limit events in the current second,
 * this one included. The counts are not exact: two CPUs can open a second at once. */
static __always_inline int trace_rate_over(void *rates, const void *k, __u64 limit)
{
    __u64 now = bpf_ktime_get_ns();
    struct trace_rate *r = bpf_map_lookup_elem(rates, k);
    if (!r) {
        struct trace_rate first = { .since_ns = now, .events = 1 };
        bpf_map_update_elem(rates, k, &first, BPF_ANY);
        return 0;
    }
    if (now - r->since_ns >= 1000000000ULL) {
        r->since_ns = now;
        r->events = 1;
        return 0;
    }
    __sync_fetch_and_add(&r->events, 1);
    return r->events > limit;
}

/* Whether a ring is past the first shed level. */
static __always_inline int trace_ring_crowded(void *ring)
{
    __u64 size = bpf_ringbuf_query(ring, BPF_RB_RING_SIZE);
    __u64 used = bpf_ringbuf_query(ring, BPF_RB_AVAIL_DATA);
    return size && used * 8 >= size * TRACE_SHED_NOISE_EIGHTHS;
}

/* Whether the event's user, in its cgroup, had its share of this second. */
static __always_inline int trace_share_used(const struct wafio_event *evt)
{
    struct trace_rate_key k = { .cgroup_id = evt->cgroup_id, .uid = evt->uid };
    return trace_rate_over(&trace_rates, &k, TRACE_SHARE_PER_SEC);
}

#define TRACE_ROUTE_DROP     0
#define TRACE_ROUTE_SHARED   1
#define TRACE_ROUTE_PRIORITY 2

/* A monitor event the trace config does not want: tracing off, a severity
 * below the minimum, or its type masked out. */
static __always_inline int trace_config_drops(struct wafio_event *evt)
{
    __u32 zero = 0;
    struct trace_config *cfg = bpf_map_lookup_elem(&trace_config_map, &zero);
    return evt->action == TRACE_ACTION_MONITOR &&
           (!cfg || !cfg->enabled || evt->severity < cfg->min_severity ||
            !(cfg->event_mask_lo & (1u << (evt->event_type - 1))));
}

/* Where an event goes after enforcement: not exported (the config does not
 * want it, or the shared ring is nearly full: counted in trace_shed_stats), the
 * shared ring, or the kill-candidate ring. A kill candidate goes to
 * trace_priority_events first and falls back to the shared ring when that is
 * full (trace_export) or its user has used its share of it; any other event may
 * be shed when the shared ring is nearly full (trace_shed_wanted), unless
 * trace_open_keep keeps it, or its user has used its share. open_name:
 * the event is an open, its path in the scratch buffer: check the final-component route
 * and the openat shed exemptions. */
static __always_inline int trace_route(struct wafio_event *evt, int open_name)
{
    if (trace_config_drops(evt))
        return TRACE_ROUTE_DROP;
    int candidate = trace_is_kill_candidate(evt) ||
                    (open_name && trace_open_scan_candidate());
    if (candidate && open_name && evt->action != TRACE_ACTION_KILL)
        candidate = trace_open_kill_match();
    if (candidate && (evt->action == TRACE_ACTION_KILL ||
                      !trace_ring_crowded(&trace_priority_events)))
        return TRACE_ROUTE_PRIORITY;
    if (!candidate && trace_shed_wanted(evt) && !(open_name && trace_open_scan_keep())) {
        trace_shed_count(evt->event_type);
        return TRACE_ROUTE_DROP;
    }
    int crowded = trace_ring_crowded(&trace_events);
    if (!candidate && !crowded)
        return TRACE_ROUTE_SHARED;
    if (!trace_share_used(evt))
        return candidate ? TRACE_ROUTE_PRIORITY : TRACE_ROUTE_SHARED;
    if (!crowded)
        return TRACE_ROUTE_SHARED;
    trace_shed_count(TRACE_SHED_SHARE);
    return TRACE_ROUTE_DROP;
}

/* Export on the ring trace_route chose; trace_stats[0] counts shared-ring
 * output failures. Every event is the start of a struct trace_held. */
static __always_inline void trace_export(struct wafio_event *evt, int priority)
{
    __u32 zero = 0;
    __u64 size = (evt->proc_flags & TRACE_EVT_FILE) && ((struct trace_held *)evt)->file[0]
                     ? sizeof(struct trace_held) : sizeof(*evt);
    if (priority) {
        if (!bpf_ringbuf_output(&trace_priority_events, evt, size, 0)) {
            trace_prio_stat(TRACE_PRIO_ROUTED);
            return;
        }
        trace_prio_stat(TRACE_PRIO_FULL);
    }
    if (bpf_ringbuf_output(&trace_events, evt, size, 0)) {
        __u64 *lost = bpf_map_lookup_elem(&trace_stats, &zero);
        if (lost)
            __sync_fetch_and_add(lost, 1);
        if (priority)
            trace_prio_stat(TRACE_PRIO_LOST);
    }
}

/* Export after enforcement. */
static __always_inline void submit_event_routed(struct wafio_event *evt, int open_name)
{
    int route = trace_route(evt, open_name);
    if (route != TRACE_ROUTE_DROP)
        trace_export(evt, route == TRACE_ROUTE_PRIORITY);
}

static __always_inline void submit_event(struct wafio_event *evt)
{
    submit_event_routed(evt, 0);
}

/* The open file behind a descriptor of this process, or 0. */
static __always_inline struct file *trace_fd_file(__u32 fd)
{
    struct task_struct *task = (void *)bpf_get_current_task();
    struct fdtable *fdt = BPF_CORE_READ(task, files, fdt);
    struct file **fds = BPF_CORE_READ(fdt, fd), *file = 0;
    if (fd < BPF_CORE_READ(fdt, max_fds))
        bpf_probe_read_kernel(&file, sizeof(file), &fds[fd]);
    return file;
}

/* Whether a descriptor of this process is an IPv4 or IPv6 socket that can carry
 * data: one that listens cannot. */
static __always_inline int trace_fd_is_inet(__u32 fd)
{
    struct file *file = trace_fd_file(fd);
    if (!file || (BPF_CORE_READ(file, f_inode, i_mode) & 0170000) != 0140000 /* S_IFSOCK */)
        return 0;
    struct socket *sock = BPF_CORE_READ(file, private_data);
    struct sock *sk = BPF_CORE_READ(sock, sk);
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    return (family == 2 || family == 10) &&
           BPF_CORE_READ(sk, __sk_common.skc_state) != 10 /* TCP_LISTEN */;
}

/* read_argv_into copies argv[1..] into evt->args as NUL-separated strings
 * (long arguments must survive: the old scheme truncated every
 * argument at 31 bytes).
 *
 * Verifier safety: fixed compile-time slot offsets via X-macro expansion:
 * every probe_write touches evt->args + <literal>, which the verifier bounds
 * statically. 8 slots × 128 bytes (127 usable per argument). Zero padding
 * between slots is invisible to the userspace NUL-split join.
 *
 * A NULL pointer ends the list. What follows it is other memory of the
 * process, its environment on a fresh stack, and must not be reported. An exec
 * with an empty list has that NULL in argv[0]. A pointer or string that cannot
 * be read marks the event TRACE_EVT_ARGS_UNREADABLE. width: the bytes of a pointer. */
#define READ_ARG_SLOT(N)                                                       \
	do {                                                                   \
		arg = NULL;                                                    \
		if (bpf_probe_read_user(&arg, width, argv + (N) * width))      \
			goto unreadable;                                       \
		if (!arg)                                                      \
			return;                                                \
		if (bpf_probe_read_user_str(                                   \
			evt->args + ((N) - 1) * TRACE_ARG_CHUNK,               \
			TRACE_ARG_CHUNK, arg) < 0)                             \
			evt->proc_flags |= TRACE_EVT_ARGS_UNREADABLE;          \
	} while (0)

static __always_inline void
read_argv_into(struct wafio_event *evt, const char *argv, __u32 width)
{
	const char *arg = NULL;

	if (bpf_probe_read_user(&arg, width, argv))
		goto unreadable;
	if (!arg)
		return;
	READ_ARG_SLOT(1); READ_ARG_SLOT(2); READ_ARG_SLOT(3); READ_ARG_SLOT(4);
	READ_ARG_SLOT(5); READ_ARG_SLOT(6); READ_ARG_SLOT(7); READ_ARG_SLOT(8);
	return;
unreadable:
	evt->proc_flags |= TRACE_EVT_ARGS_UNREADABLE;
}

/* ── Paths ──────────────────────────────────────────────────────────────────
 * trace_path_tail and trace_record_dir are functions of their own: the verifier
 * walks their loops once per program, not once per state of the caller. */

/* The end of a path that fills filename, into struct trace_path_tail of the scratch
 * event; its len stays 0 when the path cannot be read to its end. */
__noinline int trace_path_tail(__u64 path)
{
    __u32 zero = 0, off = 0;
    struct trace_held *held = bpf_map_lookup_elem(&trace_scratch, &zero);
    if (!held)
        return 0;
    struct trace_path_tail *t = (struct trace_path_tail *)(held->evt.args + TRACE_TAIL_OFF);
    t->len = 0;
#pragma clang loop unroll(full)
    for (int i = 0; i <= 4096 / (TRACE_FILENAME_LEN - 1); i++) { /* PATH_MAX */
        long n = bpf_probe_read_user_str(t->tail, sizeof(t->tail), (const char *)(path + off));
        if (n < 0)
            return 0;
        if (n < TRACE_FILENAME_LEN) {
            __u32 len = off + (n ? (__u32)n - 1 : 0); /* an empty string reads as 0 bytes */
            if (len > TRACE_FILENAME_LEN - 1)
                bpf_probe_read_user_str(t->tail, sizeof(t->tail),
                                        (const char *)(path + len - (TRACE_FILENAME_LEN - 1)));
            t->len = len;
            return 0;
        }
        off += TRACE_FILENAME_LEN - 1;
    }
    return 0;
}

static __always_inline struct mount *trace_mount(const struct vfsmount *mnt)
{
    return (struct mount *)((char *)mnt - bpf_core_field_offset(struct mount, mnt));
}

/* The path of a directory fd (TRACE_AT_FDCWD: the working directory) or of any
 * open file, name by name from the leaf up, into the args slots of the scratch
 * event from first on. Marks the event TRACE_EVT_DIR when it all fits; if not,
 * or when the file is deleted, the agent asks /proc as before. */
__noinline int trace_record_dir(__u32 dirfd, __u32 first)
{
    __u32 zero = 0;
    struct trace_held *held = bpf_map_lookup_elem(&trace_scratch, &zero);
    if (!held)
        return 0;
    struct path at = {};
    if (dirfd == TRACE_AT_FDCWD) {
        struct task_struct *task = (void *)bpf_get_current_task();
        BPF_CORE_READ_INTO(&at, task, fs, pwd);
    } else {
        struct file *file = trace_fd_file(dirfd);
        BPF_CORE_READ_INTO(&at, file, f_path);
    }
    struct dentry *d = at.dentry;
    if (!d || !at.mnt || (BPF_CORE_READ(d, d_parent) != d && !BPF_CORE_READ(d, d_hash.pprev)))
        return 0;
    struct mount *mnt = trace_mount(at.mnt);
#pragma clang loop unroll(full)
    for (__u32 i = 0; i < TRACE_DIR_SLOTS; i++) {
        if (i < first)
            continue;
        char *slot = held->evt.args + i * TRACE_DIR_NAME;
        if (d == BPF_CORE_READ(mnt, mnt.mnt_root)) {
            struct mount *parent = BPF_CORE_READ(mnt, mnt_parent);
            *slot = 0;
            if (parent == mnt) {
                held->evt.proc_flags |= TRACE_EVT_DIR;
                return 1;
            }
            d = BPF_CORE_READ(mnt, mnt_mountpoint);
            mnt = parent;
            continue;
        }
        struct dentry *up = BPF_CORE_READ(d, d_parent);
        long n = bpf_probe_read_kernel_str(slot, TRACE_DIR_NAME, BPF_CORE_READ(d, d_name.name));
        if (up == d || n <= 1 || n >= TRACE_DIR_NAME)
            return 0; /* a pipe or a socket has no directory */
        d = up;
    }
    return 0;
}

/* The path argument of an event: into filename, with the directory a relative
 * one starts from and the end of one that does not fit. */
static __always_inline void
trace_read_path(struct wafio_event *evt, __u32 dirfd, const char *fn)
{
    long n = bpf_probe_read_user_str(evt->filename, sizeof(evt->filename), fn);
    if (n < 0)
        evt->proc_flags |= TRACE_EVT_PATH_LATE;
    else if (n >= TRACE_FILENAME_LEN) {
        evt->proc_flags |= TRACE_EVT_PATH_CUT;
        trace_path_tail((__u64)fn);
    } else if (n > 1 && evt->filename[0] != '/')
        trace_record_dir(dirfd, 0);
}

/* The path of an exec, after its arguments. The end of a long one takes the last
 * three of them, the directory of a relative one the last four if none is there. */
static __always_inline void
trace_read_exec_path(struct wafio_event *evt, __u32 dirfd, const char *fn)
{
    long n = bpf_probe_read_user_str(evt->filename, sizeof(evt->filename), fn);
    char *rest = evt->args + TRACE_DIR_RENAME * TRACE_DIR_NAME;
    if (n < 0)
        evt->proc_flags |= TRACE_EVT_PATH_LATE;
    else if (n >= TRACE_FILENAME_LEN) {
        evt->proc_flags |= TRACE_EVT_PATH_CUT;
        trace_path_tail((__u64)fn);
    } else if (n > 1 && evt->filename[0] != '/' &&
               !(evt->proc_flags & TRACE_EVT_ARGS_UNREADABLE) && !rest[0] &&
               !rest[TRACE_ARG_CHUNK] && !rest[2 * TRACE_ARG_CHUNK] && !rest[3 * TRACE_ARG_CHUNK] &&
               !trace_record_dir(dirfd, TRACE_DIR_RENAME))
        __builtin_memset(rest, 0, 4 * TRACE_ARG_CHUNK); /* a part of a directory is none */
}

/* A name that is no path of a file event: a device, a mount point, a memfd. */
static __always_inline void trace_read_name(struct wafio_event *evt, const char *str)
{
    long n = bpf_probe_read_user_str(evt->filename, sizeof(evt->filename), str);
    if (n < 0)
        evt->proc_flags |= TRACE_EVT_PATH_LATE;
    else if (n >= TRACE_FILENAME_LEN)
        evt->proc_flags |= TRACE_EVT_PATH_CUT;
}

/* A second user string, into args. */
static __always_inline void trace_read_args(struct wafio_event *evt, const char *str)
{
    if (bpf_probe_read_user_str(evt->args, sizeof(evt->args), str) < 0)
        evt->proc_flags |= TRACE_EVT_ARGS_UNREADABLE;
}

/* Hold an event whose path was unreadable at entry for the exit probe of its
 * call. 0: the agent did not arm it or the map is full, and the event leaves now,
 * marked.
 * shortcut: a 32-bit exec that fails and an x32 call through a kprobe twin have no exit
 * probe, their event leaves when the thread exits; tell them apart if that matters. */
static __always_inline int trace_late_hold(struct wafio_event *evt, const void *path, const void *args)
{
    __u32 zero = 0;
    struct trace_open_ctl *ctl = bpf_map_lookup_elem(&trace_open_ctl, &zero);
    if (!ctl || !ctl->late)
        return 0;
    struct trace_held *held = (struct trace_held *)evt;
    held->path = (__u64)path;
    held->args = (__u64)args;
    __u64 key = bpf_get_current_pid_tgid();
    return !bpf_map_update_elem(&trace_late_pending, &key, held, BPF_NOEXIST);
}

/* sys_exit of a call whose events may be held: the syscall mapped the pages, so
 * the strings read now. The end of a cut path stays unknown. */
static __always_inline int trace_late_exit(__u32 type)
{
    __u64 key = bpf_get_current_pid_tgid();
    struct trace_held *held = bpf_map_lookup_elem(&trace_late_pending, &key);
    if (!held)
        return 0;
    if (held->evt.event_type == type) {
        if (held->path &&
            bpf_probe_read_user_str(held->evt.filename, sizeof(held->evt.filename),
                                    (const char *)held->path) >= TRACE_FILENAME_LEN)
            held->evt.proc_flags |= TRACE_EVT_PATH_CUT;
        if (held->args && (type == TRACE_EVENT_EXECVE || type == TRACE_EVENT_EXECVEAT))
            read_argv_into(&held->evt, (const char *)held->args, 8);
        else if (held->args)
            bpf_probe_read_user_str(held->evt.args, sizeof(held->evt.args), (const char *)held->args);
    }
    submit_event(&held->evt);
    bpf_map_delete_elem(&trace_late_pending, &key);
    return 0;
}

/* sched_process_exit of a thread that died inside the call. */
static __always_inline void trace_late_flush(void)
{
    __u64 key = bpf_get_current_pid_tgid();
    struct trace_held *held = bpf_map_lookup_elem(&trace_late_pending, &key);
    if (!held)
        return;
    submit_event(&held->evt);
    bpf_map_delete_elem(&trace_late_pending, &key);
}

/* The last step of a path event: enforced now, exported now or, when its path was
 * unreadable and nothing killed for it, by the exit probe. */
static __always_inline int
trace_path_submit(struct wafio_event *evt, const void *path, const void *args)
{
    enforce_check(evt);
    int late = evt->proc_flags & (TRACE_EVT_PATH_LATE | TRACE_EVT_ARGS_UNREADABLE);
    if (late && evt->action != TRACE_ACTION_KILL &&
        trace_late_hold(evt, (late & TRACE_EVT_PATH_LATE) ? path : 0,
                        (late & TRACE_EVT_ARGS_UNREADABLE) ? args : 0))
        return 0;
    submit_event(evt);
    return 0;
}

/* The same for a call that may be one of a 32-bit program: that has no exit probe to wait
 * for. */
static __always_inline int trace_path_leaves(struct wafio_event *evt, const void *path, int ia32)
{
    if (!ia32)
        return trace_path_submit(evt, path, 0);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

#define TRACE_TS_COMPAT   0x0002 /* in thread_info.status during a 32-bit call */

/* The call an event comes from (TRACE_CALL_*), and TRACE_EVT_DETECT_ONLY where it applies. */
static __always_inline void trace_mark_call(struct wafio_event *evt, __u32 call)
{
    __u32 type = evt->event_type;
    int detect = call == TRACE_CALL_URING &&
                 (type == TRACE_EVENT_SOCKET || type == TRACE_EVENT_BIND ||
                  type == TRACE_EVENT_LISTEN);
#if defined(__TARGET_ARCH_x86_64) || defined(__TARGET_ARCH_x86)
    if (type == TRACE_EVENT_CHMOD || type == TRACE_EVENT_CHOWN || type == TRACE_EVENT_SETUID ||
        type == TRACE_EVENT_SETGID) {
        struct task_struct *task = (void *)bpf_get_current_task();
        detect = BPF_CORE_READ(task, thread_info.status) & TRACE_TS_COMPAT;
    }
#endif
    evt->proc_flags |= call << TRACE_EVT_CALL_SHIFT | (detect ? TRACE_EVT_DETECT_ONLY : 0);
}

/* ── Open results ───────────────────────────────────────────────────────────
 * An open is traced at entry (path, severity, enforcement, routing), where its
 * result is not known. The finished event waits in trace_open_pending and the
 * sys_exit probe of its syscall exports it with ret_val and
 * TRACE_EVT_OPEN_RESULT. It leaves at entry, or without a result, when
 *  - the agent did not arm it (trace_open_ctl.defer);
 *  - something may act on it before the open returns: a kill candidate (a
 *    userspace Kill must reach a slow open; it waits when a policy asks for the
 *    file it reaches, TRACE_OPEN_FILE) or a kernel Kill (the process dies as the
 *    syscall ends);
 *  - its exit probe will not run (kind 0: an x32 task through a kprobe twin);
 *  - the map is full: TRACE_OPEN_NO_FULL;
 *  - the kernel restarts the open, or a signal handler turns the restart into
 *    EINTR: TRACE_OPEN_NO_RESTART;
 *  - the thread went on before the exit probe ran: TRACE_OPEN_NO_NEXT;
 *  - the thread exited inside the open: TRACE_OPEN_NO_EXIT.
 * An open whose path could not be read at entry (TRACE_EVT_PATH_LATE) waits for
 * its exit probe too, armed like the rest, and is judged, enforced and routed
 * there (trace_open_hold_path). It may leave as a kill candidate or after a
 * kernel Kill, with its result. A Kill policy that does not match the file name
 * then acts only when such an open returns; at entry the open has no path for
 * the policies that do. */
static __always_inline void trace_open_count(__u32 idx)
{
    __u64 *cnt = bpf_map_lookup_elem(&trace_open_stats, &idx);
    if (cnt)
        __sync_fetch_and_add(cnt, 1);
}

/* Export a waiting open on the ring chosen for it. */
static __always_inline void
trace_open_leave(struct wafio_event *pend, __u32 counter, int priority)
{
    pend->aux = 0;
    trace_open_count(counter);
    trace_export(pend, priority);
}

/* The waiting open of this thread leaves without a result and its slot is
 * released. An open still waiting for its path was never routed, so it leaves
 * only if the trace config wants an INFO open. Only an exported open counts. */
static __always_inline void trace_open_release(__u32 counter)
{
    __u64 key = bpf_get_current_pid_tgid();
    struct wafio_event *pend = bpf_map_lookup_elem(&trace_open_pending, &key);
    if (!pend)
        return;
    int path_held = pend->ret_val != 0;
    pend->ret_val = 0; /* a path still waiting leaves without it, not as a result */
    if (!path_held || !trace_config_drops(pend))
        trace_open_leave(pend, counter, pend->aux & TRACE_OPEN_PRIORITY);
    bpf_map_delete_elem(&trace_open_pending, &key);
}

/* First step of trace_open_path, before anything can drop the new open: a
 * thread entering an open has finished the last one, so an event still waiting
 * lost its exit probe and must not collect the result of a later open. */
static __always_inline void trace_open_release_stale(void)
{
    trace_open_release(TRACE_OPEN_NO_NEXT);
}

/* Put an open in trace_open_pending, for the exit probe: 1 held, 0 the agent
 * did not arm it, -1 the map is full. */
static __always_inline int trace_open_hold(struct wafio_event *evt, __u32 kind)
{
    __u32 zero = 0;
    struct trace_open_ctl *ctl = bpf_map_lookup_elem(&trace_open_ctl, &zero);
    if (!ctl || !ctl->defer || ((kind & TRACE_OPEN_PRIORITY) && !(ctl->defer & TRACE_OPEN_FILE)))
        return 0;
    __u64 key = bpf_get_current_pid_tgid();
    evt->aux = kind;
    if (!bpf_map_update_elem(&trace_open_pending, &key, evt, BPF_ANY))
        return 1;
    evt->aux = 0;
    return -1;
}

/* The last step of trace_open_enter. kind: TRACE_OPEN_KIND_* of the syscall, 0
 * when its exit probe will not run. */
static __always_inline void trace_open_submit(struct wafio_event *evt, __u32 kind)
{
    int route = trace_route(evt, 1);
    if (route == TRACE_ROUTE_DROP)
        return;
    if (kind && evt->action != TRACE_ACTION_KILL) {
        int held = trace_open_hold(evt, route == TRACE_ROUTE_PRIORITY ? kind | TRACE_OPEN_PRIORITY : kind);
        if (held > 0)
            return;
        if (held < 0)
            trace_open_count(TRACE_OPEN_NO_FULL);
    }
    trace_export(evt, route == TRACE_ROUTE_PRIORITY);
}

/* The entry read of the path failed: the helper cannot fault a page in, and a
 * page the thread never touched (the first open of a fresh fork, a path in a
 * file mapping) is not mapped until the syscall maps it. The open waits for its
 * exit probe and reads the path again there; the user pointer rides in ret_val
 * until the result replaces it. 0: it cannot wait, and goes on with an empty
 * path. */
static __always_inline int
trace_open_hold_path(struct wafio_event *evt, const char *fn, __u32 kind)
{
    if (!fn || !kind)
        return 0;
    evt->ret_val = (__s64)fn;
    if (trace_open_hold(evt, kind) > 0)
        return 1;
    evt->ret_val = 0;
    return 0;
}

/* Elevate severity only for exact sensitive path matches.
 * Use 6-char disambiguation to avoid false positives on paths like
 * /etc/pam.d/_ (p-a-m diverges at index 7 from /etc/passwd p-a-s).
 * /etc/shells  (s-h-e diverges at index 7 from /etc/shadow s-h-a).
 * All other /etc/_ paths are re-evaluated Go-side with process context. */
static __always_inline void trace_open_severity(struct wafio_event *evt)
{
    if (evt->filename[0] == '/' && evt->filename[1] == 'e' &&
        evt->filename[2] == 't' && evt->filename[3] == 'c' &&
        evt->filename[4] == '/') {
        /* /etc/shadow:  s(5)h(6)a(7)d(8)o(9)w(10)\0 */
        int is_shadow =
            evt->filename[5]=='s' && evt->filename[6]=='h' &&
            evt->filename[7]=='a' && evt->filename[8]=='d' &&
            evt->filename[9]=='o' && evt->filename[10]=='w' &&
            evt->filename[11]=='\0';
        /* /etc/passwd:  p(5)a(6)s(7)s(8)w(9)d(10)\0 */
        int is_passwd =
            evt->filename[5]=='p' && evt->filename[6]=='a' &&
            evt->filename[7]=='s' && evt->filename[8]=='s' &&
            evt->filename[9]=='w' && evt->filename[10]=='d' &&
            evt->filename[11]=='\0';
        /* /etc/sudoers: s(5)u(6)d(7)o(8)e(9)r(10)s(11)\0 */
        int is_sudoers =
            evt->filename[5]=='s' && evt->filename[6]=='u' &&
            evt->filename[7]=='d' && evt->filename[8]=='o' &&
            evt->filename[9]=='e' && evt->filename[10]=='r' &&
            evt->filename[11]=='s' &&
            (evt->filename[12]=='\0' ||
             (evt->filename[12]=='.' && evt->filename[13]=='d' && evt->filename[14]=='/'));
        if (is_shadow || ((is_passwd || is_sudoers) &&
                          ((evt->flags & 3) != 0 || (evt->flags & 01000))))
            evt->severity = SEV_HIGH;
    }

    /* O_WRONLY or O_RDWR on /proc or /sys → suspicious */
    __u32 acc_mode = evt->flags & 3; /* O_RDONLY=0, O_WRONLY=1, O_RDWR=2 */
    if (acc_mode > 0 && evt->filename[0] == '/' &&
        ((evt->filename[1] == 'p' && evt->filename[2] == 'r' &&
          evt->filename[3] == 'o' && evt->filename[4] == 'c' && evt->filename[5] == '/') ||
         (evt->filename[1] == 's' && evt->filename[2] == 'y' &&
          evt->filename[3] == 's' && evt->filename[4] == '/')))
        evt->severity = (evt->severity > SEV_MEDIUM) ? evt->severity : SEV_MEDIUM;
}

/* An open after its event is built: the path, then what depends on it. When
 * the path cannot be read the open is marked TRACE_EVT_PATH_LATE and held with
 * nothing decided (the path sets severity, enforcement and route), and
 * trace_open_late_path finishes it at exit. An open that cannot be held goes on
 * with an empty path, marked. */
static __always_inline void
trace_open_enter(struct wafio_event *evt, const char *fn, __u32 kind)
{
    bump_stat(TRACE_EVENT_OPEN);
    trace_read_path(evt, evt->detail, fn);
    if ((evt->proc_flags & TRACE_EVT_PATH_LATE) && trace_open_hold_path(evt, fn, kind))
        return;
    trace_open_severity(evt);
    enforce_check(evt);
    trace_open_submit(evt, kind); /* routed here, exported with the result */
}

static __always_inline void trace_to_scratch(const struct wafio_event *evt)
{
    __u32 zero = 0;
    struct trace_held *held = bpf_map_lookup_elem(&trace_scratch, &zero);
    if (held)
        bpf_probe_read_kernel(&held->evt, sizeof(held->evt), evt);
}

/* The exit side of trace_open_hold_path: the syscall has mapped the page, so the
 * path reads now. Returns the route. The buffer is read after the syscall, so
 * another thread may have rewritten it since the kernel copied the path; the
 * event stays marked TRACE_EVT_PATH_LATE. A path that stays unreadable (the
 * address was bad for the syscall too) leaves empty, still marked. */
static __always_inline int trace_open_late_path(struct wafio_event *pend, const char *fn)
{
    if (bpf_probe_read_user_str(pend->filename, sizeof(pend->filename), fn) >= TRACE_FILENAME_LEN)
        pend->proc_flags |= TRACE_EVT_PATH_CUT;
    trace_open_severity(pend);
    enforce_check(pend);
    trace_to_scratch(pend); /* trace_route scans the path there */
    return trace_route(pend, 1);
}

/* sys_exit of an open syscall of the given kind: the waiting open of this
 * thread leaves with the result. A restart code is not a result: the kernel runs
 * the open again, or a signal handler turns it into EINTR and nothing enters
 * again. The open leaves without a result; one held for its path reads it now,
 * since the syscall has mapped the page. */
static __always_inline int trace_open_exit(__u32 kind, __s64 ret)
{
    __u64 key = bpf_get_current_pid_tgid();
    struct wafio_event *pend = bpf_map_lookup_elem(&trace_open_pending, &key);
    if (!pend)
        return 0;
    if ((pend->aux & ~TRACE_OPEN_PRIORITY) != kind) {
        /* Not the open this exit belongs to: the older one lost its exit. */
        trace_open_release(TRACE_OPEN_NO_NEXT);
        return 0;
    }
    int restart = ret <= -TRACE_ERESTART_FIRST && ret >= -TRACE_ERESTART_LAST;
    const char *later = (const char *)pend->ret_val; /* set by trace_open_hold_path */
    if (restart && !later) {
        trace_open_release(TRACE_OPEN_NO_RESTART);
        return 0;
    }
    int priority = pend->aux & TRACE_OPEN_PRIORITY;
    pend->ret_val = restart ? 0 : ret;
    if (!restart) {
        pend->proc_flags |= TRACE_EVT_OPEN_RESULT;
        __u64 returned = bpf_ktime_get_ns(); /* an open uses no address */
        __builtin_memcpy(pend->addr, &returned, sizeof(returned));
    }
    if (later) {
        int route = trace_open_late_path(pend, later);
        if (route == TRACE_ROUTE_DROP && !priority) {
            bpf_map_delete_elem(&trace_open_pending, &key);
            return 0;
        }
        priority |= route == TRACE_ROUTE_PRIORITY;
    }
    trace_open_leave(pend, restart ? TRACE_OPEN_NO_RESTART : TRACE_OPEN_RESULT, priority);
    bpf_map_delete_elem(&trace_open_pending, &key);
    return 0;
}

/* sched_process_exit of a thread that died inside an open. */
static __always_inline void trace_open_flush(void)
{
    trace_open_release(TRACE_OPEN_NO_EXIT);
}

#define TRACE_NR_CONNECT  42
#define TRACE_NR_ACCEPT   43
#define TRACE_NR_SENDTO   44
#define TRACE_NR_SENDMSG  46
#define TRACE_NR_ACCEPT4  288
#define TRACE_NR_BIND     49
#define TRACE_NR_SENDMMSG 307
#define TRACE_NR_BIND32   361
#define TRACE_NR_SOCKETCALL32 102
#define TRACE_X32_SYSCALL_BIT 0x40000000
#define TRACE_NO_CALL     ((__u64)-1)
#define TRACE_NR_CONNECTS ((__u64)-2) /* in trace_called only: trace_socket_connect */
#define TRACE_NO_FD       ((__u32)-1)
#define TRACE_ENOSYS      38

/* The system call this thread of a program is in: its number, and its first argument when
 * that is the socket. The saved ax is -ENOSYS until the call has its result; what io_uring
 * runs after that, before the return to the program, is not part of the call. A kernel
 * thread has no program: its saved registers are not those of one. */
struct trace_running {
    __u64 nr;
    __u32 fd;
};

static __always_inline int trace_running_call(struct trace_running *c)
{
    struct task_struct *task = (void *)bpf_get_current_task();
    struct pt_regs *regs;
    if (bpf_core_enum_value_exists(enum bpf_func_id, BPF_FUNC_task_pt_regs))
        regs = (struct pt_regs *)bpf_task_pt_regs(bpf_get_current_task_btf());
    else /* before Linux 5.15: the top of the 16 KiB kernel stack */
        regs = (struct pt_regs *)((char *)BPF_CORE_READ(task, stack) + 16384 -
                                  bpf_core_type_size(struct pt_regs));
    if ((BPF_CORE_READ(regs, cs) & 3) != 3) /* the privilege level of user code */
        return 0;
    c->nr = BPF_CORE_READ(regs, ax) == (unsigned long)-TRACE_ENOSYS ? BPF_CORE_READ(regs, orig_ax)
                                                                    : TRACE_NO_CALL;
    c->fd = TRACE_NO_FD;
    if (c->nr == TRACE_NR_CONNECT || c->nr == TRACE_NR_ACCEPT || c->nr == TRACE_NR_ACCEPT4 ||
        c->nr == TRACE_NR_SENDTO || c->nr == TRACE_NR_SENDMSG || c->nr == TRACE_NR_SENDMMSG)
        c->fd = (__u32)BPF_CORE_READ(regs, di);
    return 1;
}

/* ── The file an open reached ───────────────────────────────────────────────
 * Behind a symbolic link it has another path than the call. A policy with full
 * coverage is matched on both; the agent attaches this program for the first one
 * (traceProbe.onDemand) and sets TRACE_OPEN_FILE while there is one. The function runs in
 * the thread that opens, before the open of the file system, which may wait. */
#define TRACE_FMODE_EXEC      0x20       /* in f_flags: an exec opens the file */
#define TRACE_FMODE_NOACCOUNT 0x20000000 /* overlayfs opens the file behind its own */
#define TRACE_O_NONBLOCK      0x800
#define TRACE_PF_KTHREAD      0x00200000
#define TRACE_PF_SIGNALED     0x00000400
#define TRACE_PATH_NAMES      64 /* names and mounts of a path */

/* Whether a call of the program named the file it opens here, by path or by handle: the
 * thread walks a path, and not one that the kernel opens below the first. The kernel also
 * opens files for a program that asked for something else: a fanotify event brings one to
 * its reader, a dying process writes its core.
 * io_uring opens in any call that runs its work, not in io_uring_enter alone: in
 * io_uring_register and exec, which wait for its requests, in an ioctl that runs a virtual
 * machine and where a tracer stops a call. There it does not block, which no kernel code
 * that opens a path of its own asks for. */
static __always_inline int trace_open_asked(__u32 flags)
{
    struct task_struct *task = (void *)bpf_get_current_task();
    struct nameidata *walk = BPF_CORE_READ(task, nameidata);
    struct trace_running call;
    if (!walk || BPF_CORE_READ(walk, saved) ||
        (BPF_CORE_READ(task, flags) & TRACE_PF_SIGNALED) || !trace_running_call(&call))
        return 0;
    if ((flags & TRACE_O_NONBLOCK) || call.nr == TRACE_NO_CALL /* a worker, or after a call */)
        return 1;
    switch ((__u32)call.nr & ~TRACE_X32_SYSCALL_BIT) {
    /* open, creat, openat, openat2, open_by_handle_at, acct, swapon, swapoff */
    case 2: case 85: case 257: case 437: case 304: case 163: case 167: case 168:
    /* the same of a 32-bit program, where another number */
    case 5: case 8: case 295: case 342: case 51: case 87: case 115:
        return 1;
    }
    return 0;
}

/* Whether two filename fields hold the same path, eight bytes at a time. */
static __always_inline int trace_same_path(const char *a, const char *b)
{
#pragma clang loop unroll(disable)
    for (__u32 i = 0; i < TRACE_FILENAME_LEN / 8; i++) {
        __u64 x = ((const __u64 *)a)[i], differ = x ^ ((const __u64 *)b)[i];
        __u64 end = (x - 0x0101010101010101ULL) & ~x & 0x8080808080808080ULL; /* a zero byte */
        if (!end && !differ)
            continue;
        /* The bytes up to the first zero one must be the same. */
        return end && !(differ & (end ^ (end - 1)));
    }
    return 0;
}

/* The waiting open of this thread takes the path of its file from the scratch event
 * and leaves when it is a kill candidate: the open itself may not return. The first
 * file is the one of the call: a file system may open others below it. */
static __always_inline void
trace_open_take_file(struct wafio_event *pend, struct wafio_event *evt, __u32 nameless)
{
    if (pend->proc_flags & TRACE_EVT_FILE)
        return;
    pend->proc_flags |= TRACE_EVT_FILE | nameless;
    char *file = ((struct trace_held *)pend)->file;
    file[0] = 0;
    if (!trace_same_path(pend->filename, evt->filename)) {
        bpf_probe_read_kernel_str(file, TRACE_FILENAME_LEN, evt->filename);
        evt->flags = pend->flags;
        evt->proc_flags = 0;
        /* The scratch event is of no open yet. No severity is asked of a file's name. */
        evt->uid = pend->uid;
        __builtin_memcpy(evt->comm, pend->comm, sizeof(evt->comm));
        evt->severity = ~0u;
        if (trace_open_scan_candidate() && trace_open_kill_match() &&
            (!trace_ring_crowded(&trace_priority_events) || !trace_share_used(pend)))
            pend->aux |= TRACE_OPEN_PRIORITY;
    }
    if (!(pend->aux & TRACE_OPEN_PRIORITY) || pend->ret_val /* trace_open_hold_path */)
        return;
    __u64 key = bpf_get_current_pid_tgid();
    pend->aux = 0;
    trace_export(pend, 1);
    bpf_map_delete_elem(&trace_open_pending, &key);
}

/* A mount outside every namespace (MNT_NS_INTERNAL, an ERR_PTR): of pipes, sockets and
 * memfds, and of the layers of an overlay. */
static __always_inline int trace_mount_internal(struct mount *mnt)
{
    return (__u64)BPF_CORE_READ(mnt, mnt_ns) >= (__u64)-4095;
}

/* The start of a struct dentry from d_parent on, with the bytes of a short name. */
struct trace_dentry {
    struct dentry *up;
    struct qstr name;
    char rest[48];
};

/* The path of a file from the root of its mounts, by its dentry and struct mount, into args
 * of that event of trace_scratch, where it ends at the last byte. A chroot does not shorten
 * it. Returns where it starts, 0 when the kernel has no path of the file or args does not
 * hold it, or -1 for a pipe or a memfd. */
__noinline int trace_file_path(__u64 dentry, __u64 mount, __u32 scratch)
{
    struct trace_held *held = bpf_map_lookup_elem(&trace_scratch, &scratch);
    if (!held)
        return -1;
    struct mount *mnt = (struct mount *)mount;
    struct dentry *d = (struct dentry *)dentry, *root = BPF_CORE_READ(mnt, mnt.mnt_root);
    struct trace_dentry *at = (struct trace_dentry *)held->file;
    __u32 off = sizeof(held->evt.args) - 1, up_at = bpf_core_field_offset(struct dentry, d_parent);
    held->evt.args[off] = 0;
#pragma clang loop unroll(full)
    for (int i = 0; i < TRACE_PATH_NAMES; i++) {
        if (d == root) {
            struct mount *parent = BPF_CORE_READ(mnt, mnt_parent);
            if (parent == mnt) {
                if (off == sizeof(held->evt.args) - 1)
                    held->evt.args[--off] = '/';
                return off;
            }
            d = BPF_CORE_READ(mnt, mnt_mountpoint);
            mnt = parent;
            root = BPF_CORE_READ(mnt, mnt.mnt_root);
            continue;
        }
        /* One read for a level, not three: every open pays for them. */
        bpf_probe_read_kernel(at, sizeof(*at), (char *)d + up_at);
        if (bpf_core_field_offset(struct dentry, d_name) != up_at + sizeof(at->up))
            BPF_CORE_READ_INTO(&at->name, d, d_name);
        if (at->up == d)
            return trace_mount_internal(mnt) ? -1 : 0;
        __u32 len = at->name.len & 255;
        __u64 name = (__u64)at->name.name - ((__u64)d + up_at); /* where in *at, if there */
        if (off <= len)
            return 0;
        if (name + len <= sizeof(*at)) {
            /* Whole words up to the end of the name. What they write before its start, in
             * args or in filename, the rest of the path replaces. */
            char *end = held->evt.filename + sizeof(held->evt.filename) + (off & (sizeof(held->evt.args) - 1));
#pragma clang loop unroll(full)
            for (int word = 8; word <= sizeof(at->rest); word += 8)
                *(__u64 *)(end - word) = *(__u64 *)(held->file + ((name + len - word) & 127));
            off = (off - len - 1) & (sizeof(held->evt.args) - 1);
        } else {
            off = (off - len - 1) & (sizeof(held->evt.args) - 1);
            /* The name ends before the path so far; only the verifier needs file behind it. */
            bpf_probe_read_kernel(&held->evt.args[off] + 1, len, at->name.name);
        }
        held->evt.args[off] = '/';
        d = at->up;
    }
    return 0;
}

/* The path that trace_file_path left in args, into filename. Returns
 * TRACE_EVT_NAMELESS when there is none. */
static __always_inline __u32 trace_name_file(struct wafio_event *evt, int start)
{
    evt->filename[0] = 0;
    if (start <= 0)
        return TRACE_EVT_NAMELESS;
    __u32 size = sizeof(evt->args) - start;
    /* Of a path that does not fit filename the start is enough for a directory. */
    if (size > sizeof(evt->filename))
        size = sizeof(evt->filename);
    bpf_probe_read_kernel(evt->filename, size, &evt->args[start & (sizeof(evt->args) - 1)]);
    evt->filename[sizeof(evt->filename) - 1] = 0;
    return 0;
}

/* Makes the event of an open of its own, with the path in filename. 0: it is not exported. */
static __always_inline int trace_open_own(struct wafio_event *evt, __u32 flags, __u32 nameless, __u32 call)
{
    evt->event_type = TRACE_EVENT_OPEN;
    evt->severity = SEV_INFO;
    evt->action = TRACE_ACTION_MONITOR;
    evt->flags = flags;
    trace_open_severity(evt);
    /* Before the context is read: with a raised minimum severity most opens end here. */
    if (trace_config_drops(evt))
        return 0;
    init_event(evt, TRACE_EVENT_OPEN, evt->severity);
    evt->filename[0] = nameless ? 0 : '/'; /* init_event empties the path, in this byte */
    evt->proc_flags |= nameless;
    evt->flags = flags;
    evt->detail = TRACE_AT_FDCWD;
    trace_mark_call(evt, call);
    bump_stat(TRACE_EVENT_OPEN);
    return 1;
}

/* An open that no event waits for leaves one of its own, named after its file: that of
 * a 32-bit program, through io_uring, by a file handle, or while trace_open_pending is
 * full. A kernel thread opens for others. */
SEC("kprobe/security_file_open")
int trace_opened_file(struct pt_regs *ctx)
{
    struct file *file = (struct file *)ctx->di;
    __u32 zero = 0;
    struct trace_open_ctl *ctl = bpf_map_lookup_elem(&trace_open_ctl, &zero);
    if (!ctl || !(ctl->defer & TRACE_OPEN_FILE))
        return 0;
    __u32 flags = BPF_CORE_READ(file, f_flags);
    if ((flags & TRACE_FMODE_EXEC) || (BPF_CORE_READ(file, f_mode) & TRACE_FMODE_NOACCOUNT))
        return 0;
    struct trace_held *held = bpf_map_lookup_elem(&trace_scratch, &zero);
    if (!held)
        return 0;
    struct wafio_event *evt = &held->evt;
    __u64 key = bpf_get_current_pid_tgid();
    struct wafio_event *pend = bpf_map_lookup_elem(&trace_open_pending, &key);
    struct path at = {};
    BPF_CORE_READ_INTO(&at, file, f_path);
    struct mount *mnt = trace_mount(at.mnt);
    if (!pend) {
        struct task_struct *task = (void *)bpf_get_current_task();
        if ((BPF_CORE_READ(task, flags) & TRACE_PF_KTHREAD) ||
            trace_mount_internal(mnt) ||
            !should_trace(TRACE_EVENT_OPEN, SEV_INFO))
            return 0;
    }
    int start = trace_file_path((__u64)at.dentry, (__u64)mnt, zero);
    if (start < 0)
        return 0;
    __u32 nameless = trace_name_file(evt, start);
    if (pend)
        trace_open_take_file(pend, evt, nameless);
    else if (trace_open_own(evt, flags, nameless, trace_open_asked(flags) ? TRACE_CALL_OPENED : TRACE_CALL_UNASKED))
        submit_event_routed(evt, 1);
    return 0;
}

/* security_path_mknod(directory, name, mode, device): such an open that may not create its
 * file gets to security_file_open only when the file is there: the kernel asks here before it
 * looks for a name that it has not cached. Then both leave an event. */
SEC("fexit/security_path_mknod")
int trace_refused_create(__u64 *ctx)
{
    __u32 zero = 0, scratch = TRACE_SCRATCH_REFUSED_CREATE;
    __u64 name, key = bpf_get_current_pid_tgid();
    struct trace_open_ctl *ctl = bpf_map_lookup_elem(&trace_open_ctl, &zero);
    if (!(int)ctx[4] || !ctl || !(ctl->defer & TRACE_OPEN_FILE) || bpf_map_lookup_elem(&trace_open_pending, &key) || !trace_open_asked(0) ||
        !should_trace(TRACE_EVENT_OPEN, SEV_INFO))
        return 0;
    struct trace_held *held = bpf_map_lookup_elem(&trace_scratch, &scratch);
    if (!held)
        return 0;
    struct wafio_event *evt = &held->evt;
    struct mount *mnt = trace_mount(BPF_CORE_READ((const struct path *)ctx[0], mnt));
    bpf_probe_read_kernel(&name, sizeof(name), &ctx[1]); /* a number: trace_file_path takes no pointer */
    __u32 nameless = trace_name_file(evt, trace_file_path(name, (__u64)mnt, scratch));
    /* The flags of the open are not known here: O_WRONLY | O_CREAT. */
    if (trace_open_own(evt, 0101, nameless, TRACE_CALL_OPENED)) {
        trace_to_scratch(evt); /* trace_route scans the path there */
        submit_event_routed(evt, 1);
    }
    return 0;
}

/* ═══════════════════════════════════════════════════════════════════════════
 *  SYSCALL ENTRY: tracepoint or kprobe (trace_ksys_*)
 *
 *  Each hook on a syscall with a user-string argument (path, name, module
 *  parameters) is a body over the six syscall arguments, attached one of two
 *  ways. Linux 6.19+/7.0 syscall tracepoints copy those strings from user
 *  memory in perf_syscall_enter (sys_fault_user -> trace_user_fault_read)
 *  before any BPF program runs: work the hooks never use, done with
 *  preemption toggled and retried while the CPU's context-switch count moves.
 *  The retry loop compares a 32-bit copy of that 64-bit count, so once a CPU
 *  has done 2^32 switches every copy fails 100 times and
 *  WARN_ONCE("Too many tries to read user space") fires (seen on 7.0 after
 *  21 days on one vCPU). On such a kernel (the tracepoint format carries a
 *  __<arg>_val field) the agent attaches trace_ksys_<name>, a kprobe on the
 *  syscall's arch wrapper (__x64_sys_<name>), which reads the arguments from
 *  the user pt_regs and reaches the same body; every other kernel, or a
 *  failed kprobe attach, keeps the tracepoint. Both run after seccomp and see
 *  the same arguments. trace_abi32 has the 32-bit and x32 calls.
 * ═══════════════════════════════════════════════════════════════════════════ */

/* The tracepoint record's arguments, copied out of the context: a ctx pointer
 * plus an offset must not reach the bodies (the verifier refuses modified
 * ctx pointers). */
#define TRACE_TP_ARGS(a, ctx)                                                  \
    __u64 a[6] = { (ctx)->args[0], (ctx)->args[1], (ctx)->args[2],            \
                   (ctx)->args[3], (ctx)->args[4], (ctx)->args[5] }

#if defined(__TARGET_ARCH_x86_64) || defined(__TARGET_ARCH_x86)
#define TRACE_KSYSCALL 1
/* __x64_sys_<name>(const struct pt_regs *regs): the syscall arguments are in
 * the user registers at entry (x86_64 syscall ABI: di si dx r10 r8 r9). */
static __always_inline int trace_ksyscall_args(struct pt_regs *ctx, __u64 *a)
{
    struct pt_regs *regs = (struct pt_regs *)ctx->di;
    if (!regs)
        return -1;
    a[0] = BPF_CORE_READ(regs, di);
    a[1] = BPF_CORE_READ(regs, si);
    a[2] = BPF_CORE_READ(regs, dx);
    a[3] = BPF_CORE_READ(regs, r10);
    a[4] = BPF_CORE_READ(regs, r8);
    a[5] = BPF_CORE_READ(regs, r9);
    return 0;
}
#define TRACE_KSYSCALL_ARGS(a, ctx)                                            \
    __u64 a[6] = {};                                                           \
    if (trace_ksyscall_args((ctx), a))                                         \
        return 0

/* An x32 task enters the same __x64_sys_<name> wrapper, but the syscall
 * tracepoints skip x32: an open entered here never gets its exit probe, so it
 * must not wait for one (kind 0). */
static __always_inline __u32 trace_ksyscall_open_kind(struct pt_regs *ctx, __u32 kind)
{
    struct pt_regs *regs = (struct pt_regs *)ctx->di;
    if (regs && (BPF_CORE_READ(regs, orig_ax) & TRACE_X32_SYSCALL_BIT))
        return 0;
    return kind;
}
#else
#define TRACE_KSYSCALL 0
#endif

/* ═══════════════════════════════════════════════════════════════════════════
 *  PROCESS HOOKS
 * ═══════════════════════════════════════════════════════════════════════════ */

/* ── execve(): command execution ─────────────────────────────────────────── */
static __always_inline int sys_enter_execve_args(const __u64 *a, __u32 call)
{
    if (!should_trace(TRACE_EVENT_EXECVE, SEV_INFO))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_EXECVE, SEV_INFO);
    if (!evt) return 0;

    /* args[0] = const char *filename */
    const char *fn = (const char *)a[0];

    /* Read argv[1..TRACE_MAX_ARGS-1] into evt->args as NUL-separated strings
     * (see read_argv_into for the extraction and verifier-safety notes). */
    const char *argv = (const char *)a[1];
    trace_mark_call(evt, call);
    if (argv)
        read_argv_into(evt, argv, call == TRACE_CALL_IA32 ? 4 : 8);
    trace_read_exec_path(evt, TRACE_AT_FDCWD, fn);

    /* Bump severity for suspicious executables */
    if (evt->uid == 0)
        evt->severity = SEV_LOW; /* root exec is noteworthy */

    bump_stat(TRACE_EVENT_EXECVE);
    return trace_path_submit(evt, fn, argv);
}

SEC("tracepoint/syscalls/sys_enter_execve")
int trace_sys_enter_execve(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_execve_args(a, 0);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_execve")
int trace_ksys_execve(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_execve_args(a, 0);
}
#endif

/* ── execveat(): command execution (alternate) ───────────────────────────── */
static __always_inline int sys_enter_execveat_args(const __u64 *a, __u32 call)
{
    if (!should_trace(TRACE_EVENT_EXECVEAT, SEV_INFO))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_EXECVEAT, SEV_LOW);
    if (!evt) return 0;

    /* args[0] = dirfd, args[1] = filename, args[2] = argv, args[3] = envp, args[4] = flags */
    evt->flags  = (__u32)a[4]; /* AT_ flags */
    evt->detail = (__u32)a[0]; /* dirfd */
    const char *fn = (const char *)a[1];

    /* Capture argv[1..] the same way as execve (see read_argv_into). */
    const char *argv = (const char *)a[2];
    trace_mark_call(evt, call);
    if (argv)
        read_argv_into(evt, argv, call == TRACE_CALL_IA32 ? 4 : 8);
    trace_read_exec_path(evt, evt->detail, fn);

    bump_stat(TRACE_EVENT_EXECVEAT);
    return trace_path_submit(evt, fn, argv);
}

SEC("tracepoint/syscalls/sys_enter_execveat")
int trace_sys_enter_execveat(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_execveat_args(a, 0);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_execveat")
int trace_ksys_execveat(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_execveat_args(a, 0);
}
#endif

/* ── sched_process_fork: process creation (covers clone/fork/vfork) ──────── */
/* The formatted tracepoint changed its comm fields to __data_loc in Linux 6.16.
 * Raw TP arguments remain parent/child task_struct pointers across kernels. */
SEC("raw_tracepoint/sched_process_fork")
int trace_sched_process_fork(struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *parent = (void *)ctx->args[0];
    struct task_struct *child = (void *)ctx->args[1];
    /* Protection is maintained whether or not clone events are traced. */
    protect_forked_child(parent, child);

    if (!should_trace(TRACE_EVENT_CLONE, SEV_INFO))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_CLONE, SEV_INFO);
    if (!evt) return 0;

    evt->detail = BPF_CORE_READ(child, pid);
    BPF_CORE_READ_STR_INTO(&evt->filename, child, comm);

    bump_stat(TRACE_EVENT_CLONE);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

/* ── sched_process_exit: process exit ────────────────────────────────────── */
SEC("tracepoint/sched/sched_process_exit")
int trace_sched_process_exit(struct sched_process_exit_ctx *ctx)
{
    /* Before the exit event: the calls these waited for happened first. */
    trace_open_flush();
    trace_late_flush();
    if (should_trace(TRACE_EVENT_EXIT, SEV_INFO)) {
        struct wafio_event *evt = new_event(TRACE_EVENT_EXIT, SEV_INFO);
        if (evt) {
            /* Use prio from context (exit_code not read to avoid kernel-version
             * specific task_struct offsets that break the BPF verifier). */
            evt->ret_val = 0;
            evt->detail  = (__u32)ctx->prio;

            bump_stat(TRACE_EVENT_EXIT);
            enforce_check(evt);
            submit_event(evt);
        }
    }
    /* After the event, so it still carries the process's identity flag. */
    protect_on_exit();
    return 0;
}

/* ── sched_process_exec: the strings of a held exec ──────────────────────── */
/* bprm->filename is the kernel's copy of the path, and the arguments lie one
 * after the other on the stack the kernel built. A program of its own keeps the
 * protected-set maintenance below small. */
SEC("raw_tracepoint/sched_process_exec")
int trace_exec_late(struct bpf_raw_tracepoint_args *ctx)
{
    /* The exec of a thread took over the leader's id: args[1] is its own. */
    __u64 key = (bpf_get_current_pid_tgid() >> 32 << 32) | (__u32)ctx->args[1];
    struct trace_held *held = bpf_map_lookup_elem(&trace_late_pending, &key);
    if (!held)
        return 0;
    if (held->path) {
        struct linux_binprm *bprm = (void *)ctx->args[2];
        if (bpf_probe_read_kernel_str(held->evt.filename, sizeof(held->evt.filename),
                                      BPF_CORE_READ(bprm, filename)) >= TRACE_FILENAME_LEN)
            held->evt.proc_flags |= TRACE_EVT_PATH_CUT;
    }
    __u32 zero = 0;
    struct trace_held *scratch = bpf_map_lookup_elem(&trace_scratch, &zero);
    if (held->args && scratch) {
        struct task_struct *task = (void *)bpf_get_current_task();
        __u64 at = BPF_CORE_READ(task, mm, arg_start), end = BPF_CORE_READ(task, mm, arg_end);
        long n = bpf_probe_read_user_str(scratch->evt.args, sizeof(scratch->evt.args), (void *)at);
        if (n > 0 && at + n <= end) { /* past argv[0] */
            __u64 len = end - (at + n);
            if (len > sizeof(held->evt.args))
                len = sizeof(held->evt.args);
            __builtin_memset(held->evt.args, 0, sizeof(held->evt.args));
            if (!bpf_probe_read_user(held->evt.args, len, (void *)(at + n)))
                held->evt.proc_flags &= ~TRACE_EVT_ARGS_UNREADABLE;
        }
    }
    submit_event(&held->evt);
    bpf_map_delete_elem(&trace_late_pending, &key);
    return 0;
}

/* ── sched_process_exec: protected-set maintenance only ─────────────────── */
/* No event: execve/execveat entry and exec_exit already report the exec. */
SEC("tracepoint/sched/sched_process_exec")
int trace_sched_process_exec(void *ctx)
{
    protect_on_exec();
    return 0;
}

/* ── set*uid exits: protected-set maintenance only ───────────────────────── */
/* No event: sys_enter_setuid reports the request, before the credentials change. */
SEC("tracepoint/syscalls/sys_exit_setuid")
int trace_sys_exit_setuid(void *ctx)
{
    protect_on_setuid(0);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_setreuid")
int trace_sys_exit_setreuid(void *ctx)
{
    protect_on_setuid(0);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_setresuid")
int trace_sys_exit_setresuid(struct syscall_exit_ctx *ctx)
{
    protect_on_setuid(ctx->ret < 0);
    return 0;
}

/* ── kill(): send signal ─────────────────────────────────────────────────── */
static __always_inline int trace_signal(__u32 target_pid, __u32 sig, __u32 call)
{
    /* Elevate severity for SIGKILL / SIGTERM / SIGSTOP */
    __u32 sev = SEV_INFO;
    if (sig == 9 || sig == 15 || sig == 19)
        sev = SEV_MEDIUM;
    if (call && !sig)
        return 0; /* systemd asks this way whether a process is still there */

    if (!should_trace(TRACE_EVENT_KILL, sev))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_KILL, sev);
    if (!evt) return 0;

    evt->detail = sig;
    evt->flags  = target_pid;
    trace_mark_call(evt, call);

    bump_stat(TRACE_EVENT_KILL);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_kill")
int trace_sys_enter_kill(struct syscall_enter_ctx *ctx)
{
    return trace_signal(ctx->args[0], ctx->args[1], 0);
}

/* The other ways to send a signal. A process that signals its own threads (abort,
 * the Go scheduler, garbage collectors) does so all the time: only another
 * process as the target is recorded. */
static __always_inline int trace_signal_other(__u32 target_pid, __u32 sig, __u32 call)
{
    if (target_pid == bpf_get_current_pid_tgid() >> 32)
        return 0;
    return trace_signal(target_pid, sig, call);
}

SEC("tracepoint/syscalls/sys_enter_tgkill")
int trace_sys_enter_tgkill(struct syscall_enter_ctx *ctx)
{
    return trace_signal_other(ctx->args[0], ctx->args[2], TRACE_CALL_TGKILL);
}

/* tkill names a thread, and its process is not known here.
 * shortcut: a signal to another thread of the same process is recorded too (musl's
 * pthread_kill); look the thread up when that is seen to be frequent. */
SEC("tracepoint/syscalls/sys_enter_tkill")
int trace_sys_enter_tkill(struct syscall_enter_ctx *ctx)
{
    if ((__u32)ctx->args[0] == (__u32)bpf_get_current_pid_tgid())
        return 0;
    return trace_signal(ctx->args[0], ctx->args[1], TRACE_CALL_TKILL);
}

SEC("tracepoint/syscalls/sys_enter_rt_sigqueueinfo")
int trace_sys_enter_rt_sigqueueinfo(struct syscall_enter_ctx *ctx)
{
    return trace_signal_other(ctx->args[0], ctx->args[1], TRACE_CALL_SIGQUEUE);
}

SEC("tracepoint/syscalls/sys_enter_rt_tgsigqueueinfo")
int trace_sys_enter_rt_tgsigqueueinfo(struct syscall_enter_ctx *ctx)
{
    return trace_signal_other(ctx->args[0], ctx->args[2], TRACE_CALL_SIGQUEUE);
}

/* The target is the pidfd; the agent can look it up in /proc. */
SEC("tracepoint/syscalls/sys_enter_pidfd_send_signal")
int trace_sys_enter_pidfd_send_signal(struct syscall_enter_ctx *ctx)
{
    return trace_signal(ctx->args[0], ctx->args[1], TRACE_CALL_PIDFD);
}

/* ── prctl(): process control ────────────────────────────────────────────── */
SEC("tracepoint/syscalls/sys_enter_prctl")
int trace_sys_enter_prctl(struct syscall_enter_ctx *ctx)
{
    __u32 option = (__u32)ctx->args[0];

    /* Only trace security-relevant options */
    /* PR_SET_DUMPABLE=4, PR_SET_NO_NEW_PRIVS=38, PR_SET_SECCOMP=22,
       PR_SET_NAME=15, PR_CAPBSET_DROP=24, PR_CAP_AMBIENT=47 */
    __u32 sev = SEV_INFO;
    switch (option) {
    case 22: /* PR_SET_SECCOMP */
    case 24: /* PR_CAPBSET_DROP */
    case 47: /* PR_CAP_AMBIENT */
        sev = SEV_MEDIUM;
        break;
    case 4:  /* PR_SET_DUMPABLE */
    case 15: /* PR_SET_NAME */
    case 38: /* PR_SET_NO_NEW_PRIVS */
        sev = SEV_LOW;
        break;
    default:
        return 0; /* skip uninteresting prctl options */
    }

    if (!should_trace(TRACE_EVENT_PRCTL, sev))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_PRCTL, sev);
    if (!evt) return 0;

    evt->detail = option;
    evt->flags  = (__u32)ctx->args[1]; /* arg2 */

    bump_stat(TRACE_EVENT_PRCTL);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

/* ═══════════════════════════════════════════════════════════════════════════
 *  FILE SYSTEM HOOKS
 * ═══════════════════════════════════════════════════════════════════════════ */

/* creat(path, mode) == open(path, O_CREAT | O_WRONLY | O_TRUNC, mode). */
#define TRACE_CREAT_FLAGS 01101
/* O_RDWR: what an openat2 with an unreadable open_how is taken to request. */
#define TRACE_O_RDWR 02

/* ── open event: openat() and open/creat/openat2 ────────────────────────── */
/* One event shape for every open syscall, so policies, detection rules and
 * kill-candidate routing see them alike: detail = dirfd, flags = open
 * flags; mark = TRACE_EVT_* bits for proc_flags; kind = TRACE_OPEN_KIND_* of
 * the syscall, 0 when its exit probe will not run (trace_open_enter). */
static __always_inline int
trace_open_path(__u32 dirfd, const char *fn, __u32 flags, __u32 mark, __u32 kind)
{
    trace_open_release_stale();
    if (!should_trace(TRACE_EVENT_OPEN, SEV_INFO))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_OPEN, SEV_INFO);
    if (!evt) return 0;

    evt->proc_flags |= mark;
    evt->detail = dirfd;
    evt->flags  = flags; /* open flags (O_RDWR, O_CREAT, etc.) */

    trace_open_enter(evt, fn, kind);
    return 0;
}

static __always_inline int sys_enter_openat_args(const __u64 *a, __u32 kind)
{
    /* args[0]=dfd, args[1]=filename, args[2]=flags, args[3]=mode */
    return trace_open_path((__u32)a[0], (const char *)a[1], (__u32)a[2], 0, kind);
}

SEC("tracepoint/syscalls/sys_enter_openat")
int trace_sys_enter_openat(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_openat_args(a, TRACE_OPEN_KIND_OPENAT);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_openat")
int trace_ksys_openat(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_openat_args(a, trace_ksyscall_open_kind(ctx, TRACE_OPEN_KIND_OPENAT));
}
#endif

/* openat2(dfd, filename, struct open_how *how, size): how->flags is the
 * first __u64; the kernel refuses bits above 31 (EINVAL), so the low word
 * is the whole of it. The tracepoint cannot fault a page in, so a read that
 * fails may still leave the syscall a readable how: fail closed (O_RDWR,
 * marked TRACE_EVT_ARGS_UNREADABLE). */
static __always_inline int sys_enter_openat2_args(const __u64 *a, __u32 kind)
{
    __u64 how_flags = 0;
    __u32 mark = 0;
    if (bpf_probe_read_user(&how_flags, sizeof(how_flags), (const void *)a[2]) != 0) {
        how_flags = TRACE_O_RDWR;
        mark = TRACE_EVT_ARGS_UNREADABLE;
    }
    return trace_open_path((__u32)a[0], (const char *)a[1], (__u32)how_flags, mark, kind);
}

SEC("tracepoint/syscalls/sys_enter_openat2")
int trace_sys_enter_openat2(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_openat2_args(a, TRACE_OPEN_KIND_OPENAT2);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_openat2")
int trace_ksys_openat2(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_openat2_args(a, trace_ksyscall_open_kind(ctx, TRACE_OPEN_KIND_OPENAT2));
}
#endif

/* Legacy syscalls without a dirfd (x86_64; arm64 and riscv lack them: the
 * agent skips a missing tracepoint). */
static __always_inline int sys_enter_open_args(const __u64 *a, __u32 kind)
{
    /* args[0]=filename, args[1]=flags, args[2]=mode */
    return trace_open_path(TRACE_AT_FDCWD, (const char *)a[0], (__u32)a[1], 0, kind);
}

SEC("tracepoint/syscalls/sys_enter_open")
int trace_sys_enter_open(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_open_args(a, TRACE_OPEN_KIND_OPEN);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_open")
int trace_ksys_open(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_open_args(a, trace_ksyscall_open_kind(ctx, TRACE_OPEN_KIND_OPEN));
}
#endif

static __always_inline int sys_enter_creat_args(const __u64 *a, __u32 kind)
{
    /* args[0]=pathname, args[1]=mode */
    return trace_open_path(TRACE_AT_FDCWD, (const char *)a[0], TRACE_CREAT_FLAGS, 0, kind);
}

SEC("tracepoint/syscalls/sys_enter_creat")
int trace_sys_enter_creat(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_creat_args(a, TRACE_OPEN_KIND_CREAT);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_creat")
int trace_ksys_creat(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_creat_args(a, trace_ksyscall_open_kind(ctx, TRACE_OPEN_KIND_CREAT));
}
#endif

/* The exit side of the four open syscalls: the result of the open the thread
 * entered (trace_open_exit). The kprobe twins above replace only the entry
 * hooks, so these stay tracepoints on every kernel. */
SEC("tracepoint/syscalls/sys_exit_openat")
int trace_sys_exit_openat(struct syscall_exit_ctx *ctx)
{
    return trace_open_exit(TRACE_OPEN_KIND_OPENAT, ctx->ret);
}

SEC("tracepoint/syscalls/sys_exit_openat2")
int trace_sys_exit_openat2(struct syscall_exit_ctx *ctx)
{
    return trace_open_exit(TRACE_OPEN_KIND_OPENAT2, ctx->ret);
}

SEC("tracepoint/syscalls/sys_exit_open")
int trace_sys_exit_open(struct syscall_exit_ctx *ctx)
{
    return trace_open_exit(TRACE_OPEN_KIND_OPEN, ctx->ret);
}

SEC("tracepoint/syscalls/sys_exit_creat")
int trace_sys_exit_creat(struct syscall_exit_ctx *ctx)
{
    return trace_open_exit(TRACE_OPEN_KIND_CREAT, ctx->ret);
}

/* ── unlink event: unlinkat() and unlink() ───────────────────────────────── */
static __always_inline int
trace_unlink_path(__u32 dirfd, const char *fn, __u32 flags, __u32 call)
{
    if (!should_trace(TRACE_EVENT_UNLINK, SEV_LOW))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_UNLINK, SEV_LOW);
    if (!evt) return 0;

    evt->detail = dirfd;
    evt->flags  = flags;

    trace_mark_call(evt, call);
    trace_read_path(evt, dirfd, fn);

    bump_stat(TRACE_EVENT_UNLINK);
    if (!call)
        return trace_path_submit(evt, fn, 0);
    enforce_check(evt); /* a 32-bit call has no exit probe to wait for */
    submit_event(evt);
    return 0;
}

/* The exit side of the path calls: a path the entry probe could not read
 * (trace_late_exit). */
SEC("tracepoint/syscalls/sys_exit_execveat")
int trace_sys_exit_execveat(void *ctx)
{
    return trace_late_exit(TRACE_EVENT_EXECVEAT);
}

SEC("tracepoint/syscalls/sys_exit_unlinkat")
int trace_sys_exit_unlinkat(void *ctx)
{
    return trace_late_exit(TRACE_EVENT_UNLINK);
}

SEC("tracepoint/syscalls/sys_exit_unlink")
int trace_sys_exit_unlink(void *ctx)
{
    return trace_late_exit(TRACE_EVENT_UNLINK);
}

SEC("tracepoint/syscalls/sys_exit_renameat2")
int trace_sys_exit_renameat2(void *ctx)
{
    return trace_late_exit(TRACE_EVENT_RENAME);
}

SEC("tracepoint/syscalls/sys_exit_renameat")
int trace_sys_exit_renameat(void *ctx)
{
    return trace_late_exit(TRACE_EVENT_RENAME);
}

SEC("tracepoint/syscalls/sys_exit_rename")
int trace_sys_exit_rename(void *ctx)
{
    return trace_late_exit(TRACE_EVENT_RENAME);
}

SEC("tracepoint/syscalls/sys_exit_fchmodat")
int trace_sys_exit_fchmodat(void *ctx)
{
    return trace_late_exit(TRACE_EVENT_CHMOD);
}

SEC("tracepoint/syscalls/sys_exit_fchmodat2")
int trace_sys_exit_fchmodat2(void *ctx)
{
    return trace_late_exit(TRACE_EVENT_CHMOD);
}

SEC("tracepoint/syscalls/sys_exit_chmod")
int trace_sys_exit_chmod(void *ctx)
{
    return trace_late_exit(TRACE_EVENT_CHMOD);
}

SEC("tracepoint/syscalls/sys_exit_fchownat")
int trace_sys_exit_fchownat(void *ctx)
{
    return trace_late_exit(TRACE_EVENT_CHOWN);
}

SEC("tracepoint/syscalls/sys_exit_chown")
int trace_sys_exit_chown(void *ctx)
{
    return trace_late_exit(TRACE_EVENT_CHOWN);
}

SEC("tracepoint/syscalls/sys_exit_lchown")
int trace_sys_exit_lchown(void *ctx)
{
    return trace_late_exit(TRACE_EVENT_CHOWN);
}

static __always_inline int sys_enter_unlinkat_args(const __u64 *a)
{
    /* args[0]=dfd, args[1]=pathname, args[2]=flags */
    return trace_unlink_path((__u32)a[0], (const char *)a[1], (__u32)a[2], 0);
}

SEC("tracepoint/syscalls/sys_enter_unlinkat")
int trace_sys_enter_unlinkat(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_unlinkat_args(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_unlinkat")
int trace_ksys_unlinkat(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_unlinkat_args(a);
}
#endif

static __always_inline int sys_enter_unlink_args(const __u64 *a)
{
    /* args[0]=pathname */
    return trace_unlink_path(TRACE_AT_FDCWD, (const char *)a[0], 0, 0);
}

SEC("tracepoint/syscalls/sys_enter_unlink")
int trace_sys_enter_unlink(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_unlink_args(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_unlink")
int trace_ksys_unlink(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_unlink_args(a);
}
#endif

/* The two paths of a rename event. args holds the new one and shares its space
 * with the directory of the new dirfd, or with the end of a long old path. The
 * directory serves the old path too when both dirfds are the same. */
static __always_inline void
trace_read_rename(struct wafio_event *evt, const char *old_name, const char *new_name)
{
    long new_len = bpf_probe_read_user_str(evt->args, sizeof(evt->args), new_name);
    long old_len = bpf_probe_read_user_str(evt->filename, sizeof(evt->filename), old_name);
    if (new_len < 0)
        evt->proc_flags |= TRACE_EVT_ARGS_UNREADABLE;
    if (new_len >= TRACE_ARGS_LEN || (new_len > TRACE_TAIL_OFF && old_len >= TRACE_FILENAME_LEN))
        evt->proc_flags |= TRACE_EVT_ARGS_CUT;
    if (old_len < 0) {
        evt->proc_flags |= TRACE_EVT_PATH_LATE;
    } else if (old_len >= TRACE_FILENAME_LEN) {
        evt->proc_flags |= TRACE_EVT_PATH_CUT;
        evt->args[TRACE_TAIL_OFF - 1] = 0;
        trace_path_tail((__u64)old_name);
        return;
    }
    if (new_len > 1 && new_len <= TRACE_DIR_RENAME * TRACE_DIR_NAME &&
        (evt->args[0] != '/' || (evt->filename[0] != '/' && evt->detail == evt->aux)))
        trace_record_dir(evt->aux, TRACE_DIR_RENAME);
}

/* ── rename event: renameat2() and rename()/renameat() ───────────────────── */
/* Both directory fds are recorded: detail = old dirfd, aux =
 * new dirfd, marked TRACE_EVT_DIRFDS; the agent resolves each relative path
 * against its own dirfd like the other *at calls. */
static __always_inline int
trace_rename_paths(__u32 old_dirfd, const char *old_name, __u32 new_dirfd,
                   const char *new_name, __u32 flags, __u32 call)
{
    if (!should_trace(TRACE_EVENT_RENAME, SEV_LOW))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_RENAME, SEV_LOW);
    if (!evt) return 0;

    evt->flags = flags;
    evt->detail = old_dirfd;
    evt->aux = new_dirfd;
    evt->proc_flags |= TRACE_EVT_DIRFDS;

    trace_mark_call(evt, call);
    trace_read_rename(evt, old_name, new_name);

    bump_stat(TRACE_EVENT_RENAME);
    if (!call)
        return trace_path_submit(evt, old_name, new_name);
    enforce_check(evt); /* a link and a 32-bit call have no exit probe to wait for */
    submit_event(evt);
    return 0;
}

static __always_inline int sys_enter_renameat2_args(const __u64 *a)
{
    /* args[0]=olddfd, args[1]=oldname, args[2]=newdfd, args[3]=newname, args[4]=flags */
    return trace_rename_paths((__u32)a[0], (const char *)a[1],
                              (__u32)a[2], (const char *)a[3], (__u32)a[4], 0);
}

SEC("tracepoint/syscalls/sys_enter_renameat2")
int trace_sys_enter_renameat2(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_renameat2_args(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_renameat2")
int trace_ksys_renameat2(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_renameat2_args(a);
}
#endif

static __always_inline int sys_enter_renameat_args(const __u64 *a)
{
    /* args[0]=olddfd, args[1]=oldname, args[2]=newdfd, args[3]=newname */
    return trace_rename_paths((__u32)a[0], (const char *)a[1],
                              (__u32)a[2], (const char *)a[3], 0, 0);
}

SEC("tracepoint/syscalls/sys_enter_renameat")
int trace_sys_enter_renameat(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_renameat_args(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_renameat")
int trace_ksys_renameat(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_renameat_args(a);
}
#endif

static __always_inline int sys_enter_rename_args(const __u64 *a)
{
    /* args[0]=oldname, args[1]=newname */
    return trace_rename_paths(TRACE_AT_FDCWD, (const char *)a[0],
                              TRACE_AT_FDCWD, (const char *)a[1], 0, 0);
}

SEC("tracepoint/syscalls/sys_enter_rename")
int trace_sys_enter_rename(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_rename_args(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_rename")
int trace_ksys_rename(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_rename_args(a);
}
#endif

/* ── rename event: link() and symlink() ──────────────────────────────────── */
/* A new name for a file, or a name that leads to one, does what a move does. */
static __always_inline int sys_enter_link_args(const __u64 *a)
{
    return trace_rename_paths(TRACE_AT_FDCWD, (const char *)a[0], TRACE_AT_FDCWD,
                              (const char *)a[1], 0, TRACE_CALL_LINK);
}

SEC("tracepoint/syscalls/sys_enter_link")
int trace_sys_enter_link(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_link_args(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_link")
int trace_ksys_link(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_link_args(a);
}
#endif

static __always_inline int sys_enter_linkat_args(const __u64 *a)
{
    return trace_rename_paths(a[0], (const char *)a[1], a[2], (const char *)a[3], a[4],
                              TRACE_CALL_LINK);
}

SEC("tracepoint/syscalls/sys_enter_linkat")
int trace_sys_enter_linkat(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_linkat_args(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_linkat")
int trace_ksys_linkat(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_linkat_args(a);
}
#endif

/* The text of a symlink is relative to the link, not to the process. */
static __always_inline int sys_enter_symlink_args(const __u64 *a)
{
    return trace_rename_paths(TRACE_AT_FDCWD, (const char *)a[0], TRACE_AT_FDCWD,
                              (const char *)a[1], 0, TRACE_CALL_SYMLINK);
}

SEC("tracepoint/syscalls/sys_enter_symlink")
int trace_sys_enter_symlink(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_symlink_args(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_symlink")
int trace_ksys_symlink(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_symlink_args(a);
}
#endif

static __always_inline int sys_enter_symlinkat_args(const __u64 *a)
{
    return trace_rename_paths(TRACE_AT_FDCWD, (const char *)a[0], a[1], (const char *)a[2],
                              0, TRACE_CALL_SYMLINK);
}

SEC("tracepoint/syscalls/sys_enter_symlinkat")
int trace_sys_enter_symlinkat(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_symlinkat_args(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_symlinkat")
int trace_ksys_symlinkat(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_symlinkat_args(a);
}

/* ── Unlink, rename and link through io_uring ──────────────────────────────
 * io_uring always leaves these to a worker, which no system call of the program runs.
 * The security functions have the directory and the names there, before the security
 * modules decide. */
static __always_inline int
trace_uring_path(__u32 type, __u32 call, const struct path *dir, __u64 name, __u64 to, const char *text)
{
    struct trace_running running;
    __u32 zero = 0;
    if (!trace_running_call(&running) || running.nr != TRACE_NO_CALL || !should_trace(type, SEV_LOW))
        return 0;
    struct trace_held *held = bpf_map_lookup_elem(&trace_scratch, &zero);
    if (!held)
        return 0;
    struct wafio_event *evt = &held->evt;
    __u64 mnt = (__u64)trace_mount(BPF_CORE_READ(dir, mnt)); /* both names are on it */
    init_event(evt, type, SEV_LOW);
    evt->detail = TRACE_AT_FDCWD;
    evt->aux = TRACE_AT_FDCWD;
    trace_mark_call(evt, call);
    if (text)
        bpf_probe_read_kernel_str(evt->filename, sizeof(evt->filename), text);
    else
        evt->proc_flags |= trace_name_file(evt, trace_file_path(name, mnt, zero));
    if (to) {
        int start = trace_file_path(to, mnt, zero);
        __u32 size = start > 0 ? sizeof(evt->args) - start : 0;
        evt->args[0] = 0;
        if (size) /* towards the start, so the path may overlap itself */
            bpf_probe_read_kernel(evt->args, size & (sizeof(evt->args) - 1), &evt->args[start & (sizeof(evt->args) - 1)]);
        else
            evt->proc_flags |= TRACE_EVT_ARGS_CUT;
        evt->filename[sizeof(evt->filename) - 1] = 0; /* trace_file_path may write there */
    }
    bump_stat(type);
    submit_event(evt);
    return 0;
}

/* security_path_unlink and security_path_rmdir(directory, name) */
SEC("kprobe/security_path_unlink")
int trace_uring_unlink(struct pt_regs *ctx)
{
    return trace_uring_path(TRACE_EVENT_UNLINK, TRACE_CALL_URING, (const struct path *)ctx->di, ctx->si, 0, 0);
}

/* security_path_rename(directory, name, new directory, new name, flags) */
SEC("kprobe/security_path_rename")
int trace_uring_rename(struct pt_regs *ctx)
{
    return trace_uring_path(TRACE_EVENT_RENAME, TRACE_CALL_URING, (const struct path *)ctx->di, ctx->si, ctx->cx, 0);
}

/* security_path_link(file, directory of the link, its name) */
SEC("kprobe/security_path_link")
int trace_uring_link(struct pt_regs *ctx)
{
    return trace_uring_path(TRACE_EVENT_RENAME, TRACE_CALL_LINK, (const struct path *)ctx->si, ctx->di, ctx->dx, 0);
}

/* security_path_symlink(directory, name, text) */
SEC("kprobe/security_path_symlink")
int trace_uring_symlink(struct pt_regs *ctx)
{
    return trace_uring_path(TRACE_EVENT_RENAME, TRACE_CALL_SYMLINK, (const struct path *)ctx->di, 0, ctx->si,
                            (const char *)ctx->dx);
}
#endif

/* Whether the caller is in the user namespace of the host. In any other one root is an
 * ordinary user of the host. */
static __always_inline int trace_in_host_ns(void)
{
    struct task_struct *task = (void *)bpf_get_current_task();
    return !BPF_CORE_READ(task, cred, user_ns, level);
}

/* The id that a host id has in the user namespace of the map, TRACE_ID_KEEP for none and
 * unread for a map that cannot be read: a call names the ids of its caller's namespace,
 * cred and inodes hold the host's.
 * shortcut: a map of more than five ranges is not read either (the kernel keeps those
 * in a sorted array), search map->forward if one shows up. */
static __always_inline __u32 trace_ns_id(const struct uid_gid_map *map, __u32 id, __u32 unread)
{
    struct uid_gid_extent e[5] = {};
    __u32 ranges = 0;
    if (bpf_core_read(&ranges, sizeof(ranges), &map->nr_extents) || ranges > 5 ||
        bpf_core_read(e, sizeof(e), &map->extent))
        return unread;
    for (int i = 0; i < 5; i++) {
        if (id - e[i].lower_first < e[i].count)
            return e[i].first + (id - e[i].lower_first);
    }
    return TRACE_ID_KEEP;
}

/* The id that host root has in the caller's user namespace, for a gid if gid is set, and
 * TRACE_ID_KEEP for none. 0 in the host's namespace and for a map that cannot be read. */
static __always_inline __u32 trace_ns_host_root(int gid)
{
    struct task_struct *task = (void *)bpf_get_current_task();
    const struct user_namespace *ns = BPF_CORE_READ(task, cred, user_ns);
    if (trace_in_host_ns())
        return 0;
    return trace_ns_id(gid ? &ns->gid_map : &ns->uid_map, 0, 0);
}

/* A file of devpts, which holds the pseudo terminals and nothing else. sudo, sshd and
 * login give one to its user: that is no gain of rights. */
#define TRACE_DEVPTS_MAGIC 0x1cd1
static __always_inline int trace_is_pts(struct file *file)
{
    return BPF_CORE_READ(file, f_inode, i_sb, s_magic) == TRACE_DEVPTS_MAGIC;
}

/* The same by path: /dev/pts/ and a number of up to 7 digits, the most there can be.
 * No link can stand in devpts. */
static __always_inline int trace_is_pts_path(const char *path)
{
    if (__builtin_memcmp(path, "/dev/pts/", 9))
        return 0;
    int i = 9;
#pragma unroll
    for (; i < 16; i++) {
        if (path[i] < '0' || path[i] > '9')
            break;
    }
    return i > 9 && !path[i];
}

/* ── chmod event: fchmodat() and chmod()/fchmodat2() ───────────────────── */
static __always_inline int
trace_chmod_path(__u32 dirfd, const char *fn, __u32 mode, __u32 call)
{
    if (!should_trace(TRACE_EVENT_CHMOD, SEV_LOW))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_CHMOD, SEV_LOW);
    if (!evt) return 0;

    evt->detail = dirfd;
    evt->flags  = mode; /* mode bits */
    trace_mark_call(evt, call);

    trace_read_path(evt, dirfd, fn);

    /* SUID/SGID bit → high severity */
    if (evt->flags & 06000)
        evt->severity = SEV_HIGH;

    bump_stat(TRACE_EVENT_CHMOD);
    return trace_path_leaves(evt, fn, call == TRACE_CALL_IA32);
}

static __always_inline int sys_enter_fchmodat_args(const __u64 *a)
{
    /* args[0]=dfd, args[1]=filename, args[2]=mode */
    return trace_chmod_path((__u32)a[0], (const char *)a[1], (__u32)a[2], 0);
}

SEC("tracepoint/syscalls/sys_enter_fchmodat")
int trace_sys_enter_fchmodat(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_fchmodat_args(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_fchmodat")
int trace_ksys_fchmodat(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_fchmodat_args(a);
}
#endif

/* fchmodat2 (Linux 6.6+): glibc routes fchmodat(..., AT_SYMLINK_NOFOLLOW)
 * through it. args[0]=dfd, args[1]=filename, args[2]=mode, args[3]=flags */
static __always_inline int sys_enter_fchmodat2_args(const __u64 *a)
{
    return trace_chmod_path((__u32)a[0], (const char *)a[1], (__u32)a[2], 0);
}

SEC("tracepoint/syscalls/sys_enter_fchmodat2")
int trace_sys_enter_fchmodat2(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_fchmodat2_args(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_fchmodat2")
int trace_ksys_fchmodat2(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_fchmodat2_args(a);
}
#endif

static __always_inline int sys_enter_chmod_args(const __u64 *a)
{
    /* args[0]=filename, args[1]=mode */
    return trace_chmod_path(TRACE_AT_FDCWD, (const char *)a[0], (__u32)a[1], 0);
}

SEC("tracepoint/syscalls/sys_enter_chmod")
int trace_sys_enter_chmod(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_chmod_args(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_chmod")
int trace_ksys_chmod(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_chmod_args(a);
}
#endif

/* fchmod(fd, mode): installers and editors call it on every file they write, so
 * only what the file gains counts: set-ID, execute, or write for everyone. */
static __always_inline int trace_fchmod(__u32 fd, __u32 mode)
{
    if (!(mode & 06113))
        return 0;
    if (!should_trace(TRACE_EVENT_CHMOD, SEV_LOW))
        return 0;
    struct file *file = trace_fd_file(fd);
    if (!file || !(mode & 06113 & ~BPF_CORE_READ(file, f_inode, i_mode)))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_CHMOD, SEV_LOW);
    if (!evt) return 0;

    /* A package manager sets the set-ID bits it unpacks this way, as root. In another user
     * namespace a gained bit counts on a file of host root's, or of its group. */
    __u32 gained = mode & ~BPF_CORE_READ(file, f_inode, i_mode);
    if ((mode & 06000) && !trace_is_pts(file) &&
        (trace_in_host_ns() || ((gained & 04000) && !BPF_CORE_READ(file, f_inode, i_uid.val)) ||
         ((gained & 02000) && !BPF_CORE_READ(file, f_inode, i_gid.val))))
        evt->severity = evt->uid ? SEV_HIGH : SEV_MEDIUM;
    evt->detail = fd;
    evt->flags  = mode;
    trace_mark_call(evt, TRACE_CALL_FCHMOD);
    trace_record_dir(fd, 0);

    bump_stat(TRACE_EVENT_CHMOD);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_fchmod")
int trace_sys_enter_fchmod(struct syscall_enter_ctx *ctx)
{
    return trace_fchmod(ctx->args[0], ctx->args[1]);
}

/* ── chown event: fchownat(), chown() and lchown() ───────────────────────── */
static __always_inline int
trace_chown_path(__u32 dirfd, const char *fn, __u32 uid, __u32 gid, __u32 call, int ia32)
{
    if (!should_trace(TRACE_EVENT_CHOWN, SEV_LOW))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_CHOWN, SEV_LOW);
    if (!evt) return 0;

    evt->detail = uid;
    evt->flags  = gid;
    evt->aux    = dirfd;
    evt->proc_flags |= TRACE_EVT_DIRFDS;
    trace_mark_call(evt, call);

    trace_read_path(evt, dirfd, fn);

    /* Changing ownership to root → high. tar and dpkg run as root and do it with
     * lchown for every file they unpack. */
    if (uid == 0 && (!call || call == TRACE_CALL_IA32 || (evt->uid != 0 && trace_in_host_ns())) &&
        !trace_is_pts_path(evt->filename)) {
        evt->severity = SEV_HIGH;
        if (trace_ns_host_root(0) != 0) /* 0 is another user than host root there */
            evt->proc_flags |= TRACE_EVT_NO_HOST_RIGHT;
    }

    bump_stat(TRACE_EVENT_CHOWN);
    return trace_path_leaves(evt, fn, ia32);
}

static __always_inline int sys_enter_fchownat_args(const __u64 *a)
{
    /* args[0]=dfd, args[1]=filename, args[2]=uid, args[3]=gid, args[4]=flags */
    return trace_chown_path(a[0], (const char *)a[1], a[2], a[3], 0, 0);
}

SEC("tracepoint/syscalls/sys_enter_fchownat")
int trace_sys_enter_fchownat(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_fchownat_args(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_fchownat")
int trace_ksys_fchownat(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_fchownat_args(a);
}
#endif

static __always_inline int sys_enter_chown_args(const __u64 *a)
{
    return trace_chown_path(TRACE_AT_FDCWD, (const char *)a[0], a[1], a[2], TRACE_CALL_CHOWN, 0);
}

SEC("tracepoint/syscalls/sys_enter_chown")
int trace_sys_enter_chown(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_chown_args(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_chown")
int trace_ksys_chown(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_chown_args(a);
}
#endif

static __always_inline int sys_enter_lchown_args(const __u64 *a)
{
    return trace_chown_path(TRACE_AT_FDCWD, (const char *)a[0], a[1], a[2],
                            TRACE_CALL_LCHOWN, 0);
}

SEC("tracepoint/syscalls/sys_enter_lchown")
int trace_sys_enter_lchown(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_lchown_args(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_lchown")
int trace_ksys_lchown(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_lchown_args(a);
}
#endif

/* fchown(fd, uid, gid): only a file that changes its owner. */
static __always_inline int trace_fchown(__u32 fd, __u32 uid, __u32 gid)
{
    if (uid == TRACE_ID_KEEP || !should_trace(TRACE_EVENT_CHOWN, SEV_LOW))
        return 0;
    struct file *file = trace_fd_file(fd);
    struct task_struct *task = (void *)bpf_get_current_task();
    const struct user_namespace *ns = BPF_CORE_READ(task, cred, user_ns);
    if (!file || trace_ns_id(&ns->uid_map, BPF_CORE_READ(file, f_inode, i_uid.val), TRACE_ID_KEEP) == uid)
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_CHOWN, SEV_LOW);
    if (!evt) return 0;

    evt->detail = uid;
    evt->flags  = gid;
    evt->aux    = fd;
    if (uid == 0 && evt->uid != 0 && trace_in_host_ns() && !trace_is_pts(file))
        evt->severity = SEV_HIGH;
    trace_mark_call(evt, TRACE_CALL_FCHOWN);
    trace_record_dir(fd, 0);

    bump_stat(TRACE_EVENT_CHOWN);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_fchown")
int trace_sys_enter_fchown(struct syscall_enter_ctx *ctx)
{
    return trace_fchown(ctx->args[0], ctx->args[1], ctx->args[2]);
}

/* ═══════════════════════════════════════════════════════════════════════════
 *  NETWORK HOOKS
 * ═══════════════════════════════════════════════════════════════════════════ */

static __always_inline void trace_set_addr(struct wafio_event *evt, const struct trace_sockaddr_in6 *a)
{
    evt->addr_family = a->sin6_family;
    if (a->sin6_family == 2 /* AF_INET */) {
        evt->port = trace_ntohs(a->sin6_port);
        __builtin_memcpy(evt->addr, &((const struct trace_sockaddr_in *)a)->sin_addr, 4);
    } else if (a->sin6_family == 10 /* AF_INET6 */) {
        evt->port = trace_ntohs(a->sin6_port);
        __builtin_memcpy(evt->addr, a->sin6_addr, 16);
    }
}

/* The socket address at sa, into the event. An address that cannot be read marks
 * it TRACE_EVT_ARGS_UNREADABLE and leaves the family 0. */
static __always_inline struct trace_sockaddr_in6 trace_read_addr(struct wafio_event *evt, const void *sa)
{
    struct trace_sockaddr_in6 a = {};
    long bad = bpf_probe_read_user(&a.sin6_family, sizeof(a.sin6_family), sa);
    if (a.sin6_family == 2)
        bad = bpf_probe_read_user(&a, sizeof(struct trace_sockaddr_in), sa);
    else if (a.sin6_family == 10)
        bad = bpf_probe_read_user(&a, TRACE_SOCKADDR_IN6_MIN, sa);
    if (bad)
        evt->proc_flags |= TRACE_EVT_ARGS_UNREADABLE;
    else
        trace_set_addr(evt, &a);
    return a;
}

/* An address as struct trace_called has it. The kernel sends to an IPv4 address on an IPv6
 * socket (::ffff:0:0/96) as to the IPv4 one. */
static __always_inline void trace_addr_words(__u64 *to, const struct trace_sockaddr_in6 *a)
{
    const __u32 *w = (const __u32 *)a; /* family and port, IPv4 address, IPv6 address */
    to[0] = w[0];
    to[1] = w[1];
    to[2] = 0;
    if (a->sin6_family != 10)
        return;
    if (!w[2] && !w[3] && w[4] == 0xffff0000) {
        to[0] = (w[0] & 0xffff0000) | 2;
        to[1] = w[5];
    } else {
        to[1] = w[2] | (__u64)w[3] << 32;
        to[2] = w[4] | (__u64)w[5] << 32;
    }
}

static __always_inline struct trace_called *trace_called_slot(__u64 thread)
{
    __u32 slot = (__u32)thread & (TRACE_CALLED_SLOTS - 1);
    return bpf_map_lookup_elem(&trace_called, &slot);
}

/* This thread enters a call that has an event. */
static __always_inline void trace_call_enters(__u64 nr, const struct trace_sockaddr_in6 *a)
{
    __u64 thread = bpf_get_current_pid_tgid();
    struct trace_called *c = trace_called_slot(thread);
    if (!c)
        return;
    c->nr = nr;
    if (a)
        trace_addr_words(c->to, a);
    c->thread = thread;
}

/* The call nr that this thread is in, if it has an event, else 0. */
static __always_inline struct trace_called *trace_call_noted(__u64 nr)
{
    __u64 thread = bpf_get_current_pid_tgid();
    struct trace_called *c = trace_called_slot(thread);
    return c && c->thread == thread && c->nr == nr ? c : 0;
}

static __always_inline int trace_called_to(const struct trace_called *c, const struct trace_sockaddr_in6 *a)
{
    __u64 to[3];
    trace_addr_words(to, a);
    return c->to[0] == to[0] && c->to[1] == to[1] && c->to[2] == to[2];
}

/* Whether this thread is in such a call, with that address when one is given: once for
 * each call. */
static __always_inline int trace_call_arrives(__u64 nr, const struct trace_sockaddr_in6 *a)
{
    struct trace_called *c = trace_call_noted(nr);
    if (!c || (a && !trace_called_to(c, a)))
        return 0;
    c->thread = 0;
    return 1;
}

/* ── connect(): outbound connection ──────────────────────────────────────── */
static __always_inline int trace_connect_submit(struct wafio_event *evt)
{
    /* DNS query → medium severity */
    if (evt->port == 53)
        evt->severity = SEV_MEDIUM;

    bump_stat(TRACE_EVENT_CONNECT);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int trace_sys_enter_connect(struct syscall_enter_ctx *ctx)
{
    if (!should_trace(TRACE_EVENT_CONNECT, SEV_INFO))
        return 0;

    /* args[0]=fd, args[1]=sockaddr*, args[2]=addrlen */
    void *sa_ptr = (void *)ctx->args[1];
    __u32 addrlen = (__u32)ctx->args[2];
    if (!sa_ptr || addrlen < 2)
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_CONNECT, SEV_INFO);
    if (!evt) return 0;

    evt->detail = (__u32)ctx->args[0]; /* fd */
    struct trace_sockaddr_in6 to = trace_read_addr(evt, sa_ptr);
    trace_call_enters(TRACE_NR_CONNECT, &to); /* until trace_sys_exit_connect */
    return trace_connect_submit(evt);
}

/* ── accept4(): inbound connection ───────────────────────────────────────── */
static __always_inline int trace_accept(__u32 fd, __u32 flags, __u32 call)
{
    if (!should_trace(TRACE_EVENT_ACCEPT, SEV_INFO))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_ACCEPT, SEV_INFO);
    if (!evt) return 0;

    evt->detail = fd; /* listening fd */
    evt->flags  = flags;
    trace_mark_call(evt, call);

    bump_stat(TRACE_EVENT_ACCEPT);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_accept4")
int trace_sys_enter_accept4(struct syscall_enter_ctx *ctx)
{
    /* args[0]=fd, args[1]=addr, args[2]=addrlen, args[3]=flags */
    trace_call_enters(TRACE_NR_ACCEPT4, 0);
    return trace_accept(ctx->args[0], ctx->args[3], 0);
}

/* ── bind(): port binding ────────────────────────────────────────────────── */
static __always_inline int trace_bind_submit(struct wafio_event *evt)
{
    /* Binding to privileged port → medium */
    if (evt->port > 0 && evt->port < 1024)
        evt->severity = SEV_MEDIUM;

    bump_stat(TRACE_EVENT_BIND);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_bind")
int trace_sys_enter_bind(struct syscall_enter_ctx *ctx)
{
    if (!should_trace(TRACE_EVENT_BIND, SEV_LOW))
        return 0;

    void *sa_ptr = (void *)ctx->args[1];
    __u32 addrlen = (__u32)ctx->args[2];
    if (!sa_ptr || addrlen < 2)
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_BIND, SEV_LOW);
    if (!evt) return 0;

    evt->detail = (__u32)ctx->args[0]; /* fd */
    trace_read_addr(evt, sa_ptr);
    return trace_bind_submit(evt);
}

/* ── socket(): socket creation ───────────────────────────────────────────── */
static __always_inline int trace_socket(__u32 domain, __u32 type, __u32 protocol, __u32 call)
{
    if (!should_trace(TRACE_EVENT_SOCKET, SEV_INFO))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_SOCKET, SEV_INFO);
    if (!evt) return 0;

    evt->addr_family = domain; /* AF_INET, AF_INET6, AF_UNIX, etc. */
    evt->detail      = type;   /* SOCK_STREAM, SOCK_DGRAM, SOCK_RAW */
    evt->flags       = protocol;
    trace_mark_call(evt, call);

    /* NETLINK uses SOCK_RAW for ordinary kernel/service communication. */
    if ((evt->detail & 0xff) == SOCK_RAW && evt->addr_family != 16 /* AF_NETLINK */)
        evt->severity = SEV_HIGH;

    /* RxRPC supports AFS and raw ESP supports IPsec. Socket creation alone
     * cannot distinguish those workloads from an exploit attempt. */
    if (evt->addr_family == AF_RXRPC ||
        ((evt->detail & 0xff) == SOCK_RAW && evt->flags == IPPROTO_ESP))
        evt->severity = SEV_MEDIUM;

    bump_stat(TRACE_EVENT_SOCKET);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_socket")
int trace_sys_enter_socket(struct syscall_enter_ctx *ctx)
{
    /* args[0]=domain, args[1]=type, args[2]=protocol */
    return trace_socket(ctx->args[0], ctx->args[1], ctx->args[2], 0);
}

/* ── listen(): start listening ───────────────────────────────────────────── */
static __always_inline int trace_listen(__u32 fd, __u32 backlog, __u32 call)
{
    if (!should_trace(TRACE_EVENT_LISTEN, SEV_LOW))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_LISTEN, SEV_LOW);
    if (!evt) return 0;

    evt->detail = fd;
    evt->flags  = backlog;
    trace_mark_call(evt, call);

    bump_stat(TRACE_EVENT_LISTEN);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_listen")
int trace_sys_enter_listen(struct syscall_enter_ctx *ctx)
{
    /* args[0]=fd, args[1]=backlog */
    return trace_listen(ctx->args[0], ctx->args[1], 0);
}

#if defined(__TARGET_ARCH_x86_64) || defined(__TARGET_ARCH_x86)
/* ── socket, bind and listen through io_uring ──────────────────────────────
 * io_uring alone calls __sys_socket_file and io_listen. */
SEC("kprobe/__sys_socket_file")
int trace_uring_socket(struct pt_regs *ctx)
{
    return trace_socket(ctx->di, ctx->si, ctx->dx, TRACE_CALL_URING);
}

/* __sys_bind_socket(socket, address, length), where bind() may come by as well. io_bind has
 * the address too, but not in one place in every kernel. */
SEC("kprobe/__sys_bind_socket")
int trace_uring_bind(struct pt_regs *ctx)
{
    struct task_struct *task = (void *)bpf_get_current_task();
    struct trace_running call;
    int ia32 = BPF_CORE_READ(task, thread_info.status) & TRACE_TS_COMPAT;
    if (!trace_running_call(&call) || (call.nr & ~TRACE_X32_SYSCALL_BIT) == TRACE_NR_BIND ||
        (ia32 && (call.nr == TRACE_NR_BIND32 || call.nr == TRACE_NR_SOCKETCALL32)) ||
        (int)ctx->dx < 2 || !should_trace(TRACE_EVENT_BIND, SEV_LOW))
        return 0;
    struct wafio_event *evt = new_event(TRACE_EVENT_BIND, SEV_LOW);
    if (!evt) return 0;

    struct trace_sockaddr_in6 a = {};
    bpf_probe_read_kernel(&a, sizeof(a), (const void *)ctx->si);
    trace_set_addr(evt, &a);
    evt->detail = TRACE_NO_FD;
    trace_mark_call(evt, TRACE_CALL_URING);
    return trace_bind_submit(evt);
}

/* What a listen keeps in io_kiocb.cmd. */
struct io_listen___wafio {
    int backlog;
} __attribute__((preserve_access_index));

/* io_listen(request, flags) */
SEC("kprobe/io_listen")
int trace_uring_listen(struct pt_regs *ctx)
{
    struct io_kiocb *req = (struct io_kiocb *)ctx->di;
    if (!bpf_core_type_exists(struct io_listen___wafio))
        return 0;
    struct io_listen___wafio *cmd = (void *)&req->cmd;
    return trace_listen(BPF_CORE_READ(req, cqe.fd), BPF_CORE_READ(cmd, backlog), TRACE_CALL_URING);
}
#endif

/* ── sendto(): unconnected UDP egress ──────────────────────────────────────
 *  connect()-based coverage is blind to UDP sends that never call connect:
 *  hardcoded-IP C2 beacons and DNS exfiltration both ship via sendto.
 */
SEC("tracepoint/syscalls/sys_enter_sendto")
int trace_sys_enter_sendto(struct syscall_enter_ctx *ctx)
{
    /* args[0]=fd, args[1]=buf, args[2]=len, args[4]=dest sockaddr,
     * args[5]=addrlen. A connected socket names no destination. */
    void *sa_ptr = (void *)ctx->args[4];
    __u32 addrlen = (__u32)ctx->args[5];
    if (!sa_ptr || addrlen < 2)
        return 0;
    if (!should_trace(TRACE_EVENT_SENDTO, SEV_INFO))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_SENDTO, SEV_INFO);
    if (!evt) return 0;

    evt->detail = (__u32)ctx->args[0]; /* fd */
    evt->flags  = (__u32)ctx->args[2]; /* datagram length (capped) */
    struct trace_sockaddr_in6 to = trace_read_addr(evt, sa_ptr);
    trace_call_enters(TRACE_NR_SENDTO, &to);

    bump_stat(TRACE_EVENT_SENDTO);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

#if TRACE_KSYSCALL
/* ── Sends, connects and accepts seen in the protocols ─────────────────────
 * sendmsg and accept are the hottest calls of a server, most of them on unix
 * sockets and open connections. Kprobes on the UDP, raw, ping and TCP functions
 * cost those nothing, and see every message of a sendmmsg and what io_uring and
 * 32-bit programs send, with the address the kernel uses. */

/* Whether the address of a protocol function is one it sends to itself: the IPv6
 * functions pass an IPv4 one on to their IPv4 twin, which takes no family as IPv4.
 * family 0: an IPv6 address on its way to either. */
static __always_inline int trace_own_addr(struct trace_sockaddr_in6 *a, const void *sa, __u16 family)
{
    bpf_probe_read_kernel(a, sizeof(*a), sa);
    if (family == 2) {
        /* AF_UNSPEC stands for AF_INET here; the kernel refuses any other family, and a
         * CAN socket has its own. */
        if (a->sin6_family != 0 && a->sin6_family != 2)
            return 0;
        a->sin6_family = 2;
        return 1;
    }
    const __u32 *w = (const __u32 *)a->sin6_addr;
    return a->sin6_family == 10 && (!family || w[0] || w[1] || w[2] != 0xffff0000 /* ::ffff:0:0/96 */);
}

/* The descriptor that the running call names, if that is the socket sk: io_uring has its
 * socket from elsewhere. The TCP sockets of an MPTCP one are not known by a descriptor. */
static __always_inline __u32 trace_call_fd(const struct trace_running *c, const struct sock *sk)
{
    struct task_struct *task = (void *)bpf_get_current_task();
    struct fdtable *table = BPF_CORE_READ(task, files, fdt);
    struct file *file = 0;
    if (c->fd == TRACE_NO_FD || c->fd >= BPF_CORE_READ(table, max_fds))
        return TRACE_NO_FD;
    bpf_probe_read_kernel(&file, sizeof(file), BPF_CORE_READ(table, fd) + c->fd);
    struct socket *socket = BPF_CORE_READ(file, private_data);
    const struct sock *own = BPF_CORE_READ(socket, sk);
    return own == sk || BPF_CORE_READ(own, sk_protocol) == IPPROTO_MPTCP ? c->fd : TRACE_NO_FD;
}

/* <protocol>_sendmsg(sk, msg, len). A send on a connected socket names no address
 * and stops at one read. A DNS or QUIC server names one in every reply:
 * TRACE_SENDMSG_PER_SEC of a process are recorded. */
static __always_inline int
trace_proto_send(const struct sock *sk, const struct msghdr *msg, __u32 len, __u16 family, __u32 scratch)
{
    const void *sa = BPF_CORE_READ(msg, msg_name);
    if (!sa)
        return 0;
    struct trace_sockaddr_in6 to;
    struct trace_running call;
    if (!trace_own_addr(&to, sa, family) || !trace_running_call(&call) ||
        (call.nr == TRACE_NR_SENDTO && (trace_call_arrives(TRACE_NR_SENDTO, &to) ||
                                        !should_trace(TRACE_EVENT_SENDTO, SEV_INFO))))
        return 0;
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    if (trace_rate_over(&trace_send_rates, &tgid, TRACE_SENDMSG_PER_SEC) ||
        !should_trace(TRACE_EVENT_SENDTO, SEV_INFO))
        return 0;

    struct wafio_event *evt = bpf_map_lookup_elem(&trace_scratch, &scratch);
    if (!evt) return 0;
    init_event(evt, TRACE_EVENT_SENDTO, SEV_INFO);

    evt->detail = trace_call_fd(&call, sk);
    evt->flags  = len;
    trace_mark_call(evt, TRACE_CALL_SENDMSG);
    trace_set_addr(evt, &to);

    bump_stat(TRACE_EVENT_SENDTO);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

SEC("kprobe/udp_sendmsg")
int trace_ipv4_sendmsg(struct pt_regs *ctx)
{
    return trace_proto_send((const struct sock *)ctx->di, (const struct msghdr *)ctx->si, (__u32)ctx->dx, 2, 0);
}

/* raw_sendmsg on a kernel that refuses the kprobe because a module has a function of
 * that name too (can_raw). This link takes the kernel's own. */
SEC("kprobe.multi")
int trace_raw_sendmsg_multi(struct pt_regs *ctx)
{
    return trace_proto_send((const struct sock *)ctx->di, (const struct msghdr *)ctx->si, (__u32)ctx->dx, 2, 0);
}

/* The same on a kernel without that link: before 5.18, or built without fprobe. With full
 * preemption the kernel skips it on a CPU where another thread was stopped inside it. */
SEC("fentry/raw_sendmsg")
int trace_raw_sendmsg(__u64 *ctx)
{
    return trace_proto_send((const struct sock *)ctx[0], (const struct msghdr *)ctx[1], (__u32)ctx[2], 2,
                            TRACE_SCRATCH_RAW_SEND);
}

/* security_socket_sendmsg(socket, message, length): a send that a security module refuses
 * gets to no protocol. Every write to a socket passes here, so the agent attaches this
 * program when Kill blocking is turned on (sendProbe). */
SEC("fexit/security_socket_sendmsg")
int trace_refused_send(__u64 *ctx)
{
    const struct msghdr *msg = (const struct msghdr *)ctx[1];
    __u16 family = 0;
    if (!(int)ctx[3])
        return 0;
    bpf_probe_read_kernel(&family, sizeof(family), BPF_CORE_READ(msg, msg_name));
    return trace_proto_send(BPF_CORE_READ((struct socket *)ctx[0], sk), msg, (__u32)ctx[2], family == 10 ? 0 : 2,
                            TRACE_SCRATCH_REFUSED_SEND);
}

SEC("kprobe/udpv6_sendmsg")
int trace_ipv6_sendmsg(struct pt_regs *ctx)
{
    return trace_proto_send((const struct sock *)ctx->di, (const struct msghdr *)ctx->si, (__u32)ctx->dx, 10, 0);
}

/* Whether a program made the socket, or the kernel made it for the MPTCP one of a program. */
static __always_inline int trace_program_socket(struct tcp_sock *tp)
{
    if (bpf_core_field_exists(tp->is_mptcp) && BPF_CORE_READ(tp, is_mptcp))
        return 1;
    return !BPF_CORE_READ_BITFIELD_PROBED((struct sock *)tp, sk_kern_sock);
}

/* tcp_v4_connect and tcp_v6_connect(sk, address, length): a send with MSG_FASTOPEN, told
 * by a request in the socket, and a connection that has no event yet, as for a mount.
 * trace_socket_connect marks the ones it recorded. A connection that was refused leaves
 * its mark behind, which must not hide one that the kernel makes later. */
static __always_inline int trace_tcp_connect(struct pt_regs *ctx, __u16 family)
{
    struct tcp_sock *tp = (struct tcp_sock *)ctx->di;
    int fastopen = BPF_CORE_READ(tp, fastopen_req) != 0;
    struct trace_sockaddr_in6 to;
    struct trace_running call;
    if (!trace_running_call(&call) || !trace_own_addr(&to, (const void *)ctx->si, family) ||
        (call.nr == TRACE_NR_CONNECT && trace_call_arrives(TRACE_NR_CONNECT, 0)) ||
        (!fastopen && trace_program_socket(tp) && trace_call_arrives(TRACE_NR_CONNECTS, 0)) ||
        !should_trace(TRACE_EVENT_CONNECT, SEV_INFO))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_CONNECT, SEV_INFO);
    if (!evt) return 0;

    evt->detail = trace_call_fd(&call, (const struct sock *)ctx->di);
    trace_mark_call(evt, fastopen ? TRACE_CALL_FASTOPEN : TRACE_CALL_CONNECTED);
    trace_set_addr(evt, &to);
    return trace_connect_submit(evt);
}

SEC("kprobe/tcp_v4_connect")
int trace_ipv4_fastopen(struct pt_regs *ctx)
{
    return trace_tcp_connect(ctx, 2);
}

SEC("kprobe/tcp_v6_connect")
int trace_ipv6_fastopen(struct pt_regs *ctx)
{
    return trace_tcp_connect(ctx, 10);
}

/* security_socket_connect(socket, address, length): a connect of a 32-bit program or
 * through io_uring, and the address that the kernel took when it is not the one that
 * trace_sys_enter_connect read: the program can change it, or its page was not in memory.
 * The security modules decide after this, so a connect they refuse has its event too. A
 * cgroup program, which may send every connection of a host elsewhere, changes the address
 * later. */
SEC("kprobe/security_socket_connect")
int trace_socket_connect(struct pt_regs *ctx)
{
    struct trace_sockaddr_in6 to = {};
    struct trace_running call;
    __u32 len = (__u32)ctx->dx;
    bpf_probe_read_kernel(&to.sin6_family, sizeof(to.sin6_family), (const void *)ctx->si);
    if (to.sin6_family == 2 ? len < sizeof(struct trace_sockaddr_in)
                            : to.sin6_family != 10 || len < TRACE_SOCKADDR_IN6_MIN)
        return 0;
    if (!trace_running_call(&call) || !should_trace(TRACE_EVENT_CONNECT, SEV_INFO))
        return 0;
    bpf_probe_read_kernel(&to, TRACE_SOCKADDR_IN6_MIN, (const void *)ctx->si);
    struct socket *socket = (struct socket *)ctx->di;
    const struct sock *sk = BPF_CORE_READ(socket, sk);
    struct trace_called *c = trace_call_noted(TRACE_NR_CONNECT);
    if (c && call.nr == TRACE_NR_CONNECT) {
        if (trace_called_to(c, &to))
            return 0;
    } else {
        __u16 protocol = BPF_CORE_READ(sk, sk_protocol);
        if (protocol == IPPROTO_TCP || protocol == IPPROTO_MPTCP) {
            /* io_uring comes again for the result of a connection that is under way. */
            if (BPF_CORE_READ(socket, state) == SS_CONNECTING)
                return 0;
            trace_call_enters(TRACE_NR_CONNECTS, 0); /* for trace_tcp_connect */
        }
    }

    struct wafio_event *evt = new_event(TRACE_EVENT_CONNECT, SEV_INFO);
    if (!evt) return 0;

    evt->detail = trace_call_fd(&call, sk);
    trace_mark_call(evt, TRACE_CALL_CONNECTED);
    trace_set_addr(evt, &to);
    return trace_connect_submit(evt);
}

/* The accept of a TCP listener; trace_sys_enter_accept4 has the other call. */
SEC("kprobe/inet_csk_accept")
int trace_inet_accept(struct pt_regs *ctx)
{
    struct trace_running call;
    if (!trace_running_call(&call))
        return 0;
    __u32 fd = trace_call_fd(&call, (const struct sock *)ctx->di);
    if (call.nr == TRACE_NR_ACCEPT4 && fd != TRACE_NO_FD && trace_call_arrives(TRACE_NR_ACCEPT4, 0))
        return 0;
    return trace_accept(fd, 0, TRACE_CALL_ACCEPT);
}
#endif

/* ── bpf(): BPF program/map manipulation ───────────────────────────────────
 *  A runtime-security product must see attackers loading their own BPF
 *  (rootkits, hidden keyloggers). The agent's own bpf() traffic is dropped by
 *  the agent-pid filter in should_trace(). args[0]=cmd (BPF_MAP_CREATE=0,
 *  BPF_PROG_LOAD=5, ...).
 */
SEC("tracepoint/syscalls/sys_enter_bpf")
int trace_sys_enter_bpf(struct syscall_enter_ctx *ctx)
{
    /* Reads and inventory are routine monitoring. Map mutation is noteworthy;
     * program/link changes retain high severity regardless of process name. */
    __u32 sev = SEV_HIGH;
    switch ((__u32)ctx->args[0]) {
    case BPF_MAP_LOOKUP_ELEM: case BPF_MAP_GET_NEXT_KEY:
    case BPF_OBJ_GET: case BPF_PROG_GET_NEXT_ID: case BPF_MAP_GET_NEXT_ID:
    case BPF_PROG_GET_FD_BY_ID: case BPF_MAP_GET_FD_BY_ID:
    case BPF_OBJ_GET_INFO_BY_FD: case BPF_PROG_QUERY:
    case BPF_BTF_GET_FD_BY_ID: case BPF_TASK_FD_QUERY:
    case BPF_BTF_GET_NEXT_ID: case BPF_MAP_LOOKUP_BATCH:
    case BPF_LINK_GET_FD_BY_ID: case BPF_LINK_GET_NEXT_ID:
        sev = SEV_INFO;
        break;
    case BPF_MAP_CREATE: case BPF_MAP_UPDATE_ELEM: case BPF_MAP_DELETE_ELEM:
    case BPF_MAP_LOOKUP_AND_DELETE_ELEM: case BPF_MAP_FREEZE:
    case BPF_MAP_LOOKUP_AND_DELETE_BATCH: case BPF_MAP_UPDATE_BATCH:
    case BPF_MAP_DELETE_BATCH: case BPF_OBJ_PIN: case BPF_BTF_LOAD:
    case BPF_ENABLE_STATS: case BPF_ITER_CREATE:
        sev = SEV_MEDIUM;
        break;
    }
    if (!should_trace(TRACE_EVENT_BPF_SYSCALL, sev))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_BPF_SYSCALL, sev);
    if (!evt) return 0;

    evt->detail = (__u32)ctx->args[0]; /* bpf() cmd */

    bump_stat(TRACE_EVENT_BPF_SYSCALL);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

/* ── sys_exit execve: did the exec actually succeed? ───────────────────────
 *  Enter-side events cannot distinguish a successful exec from an exploit
 *  spray of failing ones. ret_val<0 = failed exec (ENOENT/EACCES/...): the
 *  canonical signature of exploit brute-forcing.
 */
SEC("tracepoint/syscalls/sys_exit_execve")
int trace_sys_exit_execve(struct syscall_exit_ctx *ctx)
{
    trace_late_exit(TRACE_EVENT_EXECVE); /* a failed one: no sched_process_exec */
    __u32 sev = (ctx->ret < 0) ? SEV_LOW : SEV_INFO;
    if (!should_trace(TRACE_EVENT_EXEC_EXIT, sev))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_EXEC_EXIT, sev);
    if (!evt) return 0;

    evt->ret_val = ctx->ret;

    bump_stat(TRACE_EVENT_EXEC_EXIT);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

/* ── sys_exit connect: successful vs failed connection ─────────────────────
 *  Enables userspace rules like "successful connection to internal range"
 *  (ret_val >= 0) without the noise of refused/dropped attempts.
 */
SEC("tracepoint/syscalls/sys_exit_connect")
int trace_sys_exit_connect(struct syscall_exit_ctx *ctx)
{
    trace_call_arrives(TRACE_NR_CONNECT, 0); /* one of another protocol, or refused early */
    if (!should_trace(TRACE_EVENT_CONNECT_EXIT, SEV_INFO))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_CONNECT_EXIT, SEV_INFO);
    if (!evt) return 0;

    evt->ret_val = ctx->ret;

    bump_stat(TRACE_EVENT_CONNECT_EXIT);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

/* ═══════════════════════════════════════════════════════════════════════════
 *  SECURITY HOOKS
 * ═══════════════════════════════════════════════════════════════════════════ */

/* setre[s]uid and setre[s]gid: old and want hold the real, effective and saved
 * id. Daemons and logins switch the effective id back and forth with these calls,
 * so two cases are recorded: id 0 for a process that holds it in none of the three
 * and has the capability to take it (sshd asks without one, to see that it is
 * refused; below the host's user namespace 0 is an ordinary user), and a new real
 * id. Group 0 gives nothing to a program that runs as root already: sudo, doas and
 * pkexec take it for their command. */
#define TRACE_CAP_SETGID 6
#define TRACE_CAP_SETUID 7
static __always_inline int
trace_set_ids(__u32 type, const __u32 *old, const __u32 *want, __u32 call)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    const struct cred *cred = BPF_CORE_READ(task, cred);
    const struct user_namespace *ns = BPF_CORE_READ(cred, user_ns);
    int root = want[0] == 0 || want[1] == 0 || want[2] == 0;
    __u64 caps = 0; /* kernel_cap_t: two __u32 up to 6.2, a __u64 since */
    bpf_core_read(&caps, sizeof(caps), &cred->cap_effective);
    __u64 needed = 1ULL << (type == TRACE_EVENT_SETUID ? TRACE_CAP_SETUID : TRACE_CAP_SETGID);
    __u32 sev;
    if (root && old[0] && old[1] && old[2] && BPF_CORE_READ(cred, euid.val) && (caps & needed) &&
        trace_in_host_ns())
        sev = type == TRACE_EVENT_SETUID ? SEV_CRITICAL : SEV_HIGH;
    else if (want[0] != TRACE_ID_KEEP &&
             want[0] != trace_ns_id(type == TRACE_EVENT_SETUID ? &ns->uid_map : &ns->gid_map, old[0],
                                     TRACE_ID_KEEP))
        sev = SEV_LOW;
    else
        return 0;
    if (!should_trace(type, sev))
        return 0;

    struct wafio_event *evt = new_event(type, sev);
    if (!evt) return 0;

    evt->detail = root ? 0 : want[0] != TRACE_ID_KEEP ? want[0] : want[1];
    trace_mark_call(evt, call);

    bump_stat(type);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

static __always_inline int trace_set_uids(__u32 r, __u32 e, __u32 s, __u32 call)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    const struct cred *cred = BPF_CORE_READ(task, cred);
    __u32 old[3] = { BPF_CORE_READ(cred, uid.val), BPF_CORE_READ(cred, euid.val),
                     BPF_CORE_READ(cred, suid.val) };
    __u32 want[3] = { r, e, s };
    return trace_set_ids(TRACE_EVENT_SETUID, old, want, call);
}

static __always_inline int trace_set_gids(__u32 r, __u32 e, __u32 s, __u32 call)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    const struct cred *cred = BPF_CORE_READ(task, cred);
    __u32 old[3] = { BPF_CORE_READ(cred, gid.val), BPF_CORE_READ(cred, egid.val),
                     BPF_CORE_READ(cred, sgid.val) };
    __u32 want[3] = { r, e, s };
    return trace_set_ids(TRACE_EVENT_SETGID, old, want, call);
}

SEC("tracepoint/syscalls/sys_enter_setreuid")
int trace_sys_enter_setreuid(struct syscall_enter_ctx *ctx)
{
    return trace_set_uids(ctx->args[0], ctx->args[1], TRACE_ID_KEEP, TRACE_CALL_SETREUID);
}

SEC("tracepoint/syscalls/sys_enter_setresuid")
int trace_sys_enter_setresuid(struct syscall_enter_ctx *ctx)
{
    return trace_set_uids(ctx->args[0], ctx->args[1], ctx->args[2], TRACE_CALL_SETRESUID);
}

SEC("tracepoint/syscalls/sys_enter_setregid")
int trace_sys_enter_setregid(struct syscall_enter_ctx *ctx)
{
    return trace_set_gids(ctx->args[0], ctx->args[1], TRACE_ID_KEEP, TRACE_CALL_SETREGID);
}

SEC("tracepoint/syscalls/sys_enter_setresgid")
int trace_sys_enter_setresgid(struct syscall_enter_ctx *ctx)
{
    return trace_set_gids(ctx->args[0], ctx->args[1], ctx->args[2], TRACE_CALL_SETRESGID);
}

/* ── setuid(): privilege change ──────────────────────────────────────────── */
static __always_inline int trace_setuid(__u32 target_uid, __u32 call)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u32 current_uid = BPF_CORE_READ(task, cred, euid.val);
    /* Entry evidence: a request, not proof the credential change succeeded. */
    __u32 sev = target_uid == current_uid ? SEV_INFO :
                target_uid == 0 ? SEV_CRITICAL : SEV_LOW;

    if (!should_trace(TRACE_EVENT_SETUID, sev))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_SETUID, sev);
    if (!evt) return 0;

    evt->detail = target_uid;
    if (sev == SEV_CRITICAL && trace_ns_host_root(0) != 0)
        evt->proc_flags |= TRACE_EVT_NO_HOST_RIGHT;

    trace_mark_call(evt, call);

    bump_stat(TRACE_EVENT_SETUID);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setuid")
int trace_sys_enter_setuid(struct syscall_enter_ctx *ctx)
{
    return trace_setuid(ctx->args[0], 0);
}

/* ── setgid(): privilege change ──────────────────────────────────────────── */
static __always_inline int trace_setgid(__u32 target_gid, __u32 call)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u32 current_gid = BPF_CORE_READ(task, cred, egid.val);
    __u32 sev = target_gid == current_gid ? SEV_INFO :
                target_gid == 0 ? SEV_HIGH : SEV_LOW;

    if (!should_trace(TRACE_EVENT_SETGID, sev))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_SETGID, sev);
    if (!evt) return 0;

    evt->detail = target_gid;
    if (sev == SEV_HIGH && trace_ns_host_root(1) != 0)
        evt->proc_flags |= TRACE_EVT_NO_HOST_RIGHT;

    trace_mark_call(evt, call);

    bump_stat(TRACE_EVENT_SETGID);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setgid")
int trace_sys_enter_setgid(struct syscall_enter_ctx *ctx)
{
    return trace_setgid(ctx->args[0], 0);
}

/* ── ptrace(): process debug/injection ───────────────────────────────────── */
SEC("tracepoint/syscalls/sys_enter_ptrace")
int trace_sys_enter_ptrace(struct syscall_enter_ctx *ctx)
{
    __u32 request    = (__u32)ctx->args[0];
    __u32 target_pid = (__u32)ctx->args[1];

    /* Preserve alerts for attach, writes and unknown requests. Ordinary
     * debugger reads/control and self-tracing carry no injection evidence. */
    __u32 sev = SEV_HIGH;
    switch (request) {
    case 0: /* TRACEME */
    case 1: case 2: case 3: /* PEEK{TEXT,DATA,USER} */
    case 7: case 9: case 17: /* CONT, SINGLESTEP, DETACH */
    case 12: case 14: case 18: /* GETREGS, GETFPREGS, GETFPXREGS */
    case 0x4201: case 0x4202: case 0x4204: /* GETEVENTMSG, GETSIGINFO, GETREGSET */
    case 0x4207: case 0x4208: case 0x4209: /* INTERRUPT, LISTEN, PEEKSIGINFO */
    case 0x420a: case 0x420e: /* GETSIGMASK, GET_SYSCALL_INFO */
        sev = SEV_LOW;
        break;
    }

    if (!should_trace(TRACE_EVENT_PTRACE, sev))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_PTRACE, sev);
    if (!evt) return 0;

    evt->detail = request;
    evt->flags  = target_pid;

    bump_stat(TRACE_EVENT_PTRACE);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

/* ── finit_module() / init_module(): kernel module loading ───────────────── */
static __always_inline int sys_enter_finit_module_args(const __u64 *a)
{
    /* Kernel module loading is always critical */
    if (!should_trace(TRACE_EVENT_MODULE_LOAD, SEV_CRITICAL))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_MODULE_LOAD, SEV_CRITICAL);
    if (!evt) return 0;

    /* args[0]=fd, args[1]=param_values, args[2]=flags */
    evt->detail = (__u32)a[0]; /* fd */
    evt->flags  = (__u32)a[2]; /* MODULE_INIT_* flags */

    const char *params = (const char *)a[1];
    if (params)
        trace_read_args(evt, params);

    bump_stat(TRACE_EVENT_MODULE_LOAD);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_finit_module")
int trace_sys_enter_finit_module(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_finit_module_args(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_finit_module")
int trace_ksys_finit_module(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_finit_module_args(a);
}
#endif

static __always_inline int sys_enter_init_module_args(const __u64 *a)
{
    if (!should_trace(TRACE_EVENT_INIT_MODULE, SEV_CRITICAL))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_INIT_MODULE, SEV_CRITICAL);
    if (!evt) return 0;

    /* args[0]=module_image, args[1]=len, args[2]=param_values */
    evt->detail = (__u32)a[1]; /* module image length */

    const char *params = (const char *)a[2];
    if (params)
        trace_read_args(evt, params);

    bump_stat(TRACE_EVENT_INIT_MODULE);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_init_module")
int trace_sys_enter_init_module(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_init_module_args(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_init_module")
int trace_ksys_init_module(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_init_module_args(a);
}
#endif

/* ── mount(): filesystem mount ───────────────────────────────────────────── */
static __always_inline int sys_enter_mount_args(const __u64 *a)
{
    if (!should_trace(TRACE_EVENT_MOUNT, SEV_HIGH))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_MOUNT, SEV_HIGH);
    if (!evt) return 0;

    /* args[0]=dev_name, args[1]=dir_name, args[2]=type, args[3]=flags, args[4]=data */
    evt->flags = (__u32)a[3]; /* mount flags */

    const char *dev = (const char *)a[0];
    if (dev)
        trace_read_name(evt, dev);

    const char *dir = (const char *)a[1];
    if (dir)
        trace_read_args(evt, dir);

    bump_stat(TRACE_EVENT_MOUNT);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_mount")
int trace_sys_enter_mount(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_mount_args(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_mount")
int trace_ksys_mount(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_mount_args(a);
}
#endif

/* move_mount(from_dfd, from_path, to_dfd, to_path, flags): the step of the newer
 * mount calls (fsopen, fsmount, open_tree) that puts a filesystem in the tree.
 * systemd and mount(8) use it as well, so it is not HIGH by itself. */
static __always_inline int trace_move_mount(const __u64 *a)
{
    if (!should_trace(TRACE_EVENT_MOUNT, SEV_MEDIUM))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_MOUNT, SEV_MEDIUM);
    if (!evt) return 0;

    evt->detail = (__u32)a[0]; /* the detached mount, when from_path is empty */
    evt->flags  = (__u32)a[4];
    evt->aux    = (__u32)a[2];
    evt->proc_flags |= TRACE_EVT_DIRFDS;
    trace_mark_call(evt, TRACE_CALL_MOVE_MOUNT);
    trace_read_name(evt, (const char *)a[1]);
    trace_read_args(evt, (const char *)a[3]);

    bump_stat(TRACE_EVENT_MOUNT);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_move_mount")
int trace_sys_enter_move_mount(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return trace_move_mount(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_move_mount")
int trace_ksys_move_mount(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return trace_move_mount(a);
}
#endif

/* ── umount2(): filesystem unmount ───────────────────────────────────────── */
static __always_inline int sys_enter_umount_args(const __u64 *a)
{
    if (!should_trace(TRACE_EVENT_UMOUNT, SEV_MEDIUM))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_UMOUNT, SEV_MEDIUM);
    if (!evt) return 0;

    /* args[0]=name, args[1]=flags */
    evt->flags = (__u32)a[1];

    const char *name = (const char *)a[0];
    if (name)
        trace_read_name(evt, name);

    bump_stat(TRACE_EVENT_UMOUNT);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_umount")
int trace_sys_enter_umount(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_umount_args(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_umount")
int trace_ksys_umount(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_umount_args(a);
}
#endif

/* ── mprotect(): memory protection change ────────────────────────────────── */
static __always_inline int
trace_mprotect(__u64 addr, __u64 len, __u32 prot, __u32 sev, __u32 call)
{
    if (!should_trace(TRACE_EVENT_MPROTECT, sev))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_MPROTECT, sev);
    if (!evt) return 0;

    evt->flags = prot;
    evt->detail = (__u32)(addr & 0xFFFFFFFF); /* low 32 bits of address */
    trace_mark_call(evt, call);

    /* The full address and length as two u64; the agent writes them out as text. */
    __builtin_memcpy(evt->args, &addr, 8);
    __builtin_memcpy(evt->args + 8, &len, 8);

    bump_stat(TRACE_EVENT_MPROTECT);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

/* Only care about making memory executable (PROT_EXEC=4);
 * PROT_WRITE + PROT_EXEC = W^X violation → critical */
static __always_inline int
trace_mprotect_exec(__u64 addr, __u64 len, __u32 prot, __u32 call)
{
    if (!(prot & 4))
        return 0;
    return trace_mprotect(addr, len, prot, (prot & 2) ? SEV_CRITICAL : SEV_MEDIUM, call);
}

SEC("tracepoint/syscalls/sys_enter_mprotect")
int trace_sys_enter_mprotect(struct syscall_enter_ctx *ctx)
{
    /* args[0]=addr, args[1]=len, args[2]=prot */
    return trace_mprotect_exec(ctx->args[0], ctx->args[1], ctx->args[2], 0);
}

SEC("tracepoint/syscalls/sys_enter_pkey_mprotect")
int trace_sys_enter_pkey_mprotect(struct syscall_enter_ctx *ctx)
{
    if (((__u32)ctx->args[2] & 6) == 6) /* V8 keeps its code space so, behind a key */
        return trace_mprotect(ctx->args[0], ctx->args[1], ctx->args[2], SEV_MEDIUM, TRACE_CALL_PKEY);
    return trace_mprotect_exec(ctx->args[0], ctx->args[1], ctx->args[2], TRACE_CALL_PKEY);
}

/* mmap(): every process maps its libraries executable, so only memory that is
 * writable and executable at once counts. Private anonymous memory of that kind is
 * what JIT and regex compilers ask for. */
SEC("tracepoint/syscalls/sys_enter_mmap")
int trace_sys_enter_mmap(struct syscall_enter_ctx *ctx)
{
    if ((ctx->args[2] & 6) != 6)
        return 0;
    __u32 sev = (ctx->args[3] & 0x22) == 0x22 /* MAP_PRIVATE | MAP_ANONYMOUS */ ? SEV_LOW : SEV_MEDIUM;
    return trace_mprotect(ctx->args[0], ctx->args[1], ctx->args[2], sev, TRACE_CALL_MMAP);
}

/* ── memfd_create(): anonymous memory-backed file creation ───────────────── */
static __always_inline int sys_enter_memfd_create_args(const __u64 *a)
{
    /* Creation is also used for ordinary shared memory; execution is separate. */
    if (!should_trace(TRACE_EVENT_MEMFD, SEV_MEDIUM))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_MEMFD, SEV_MEDIUM);
    if (!evt) return 0;

    /* args[0]=name, args[1]=flags */
    evt->flags = (__u32)a[1];

    const char *name = (const char *)a[0];
    if (name)
        trace_read_name(evt, name);

    bump_stat(TRACE_EVENT_MEMFD);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_memfd_create")
int trace_sys_enter_memfd_create(struct syscall_enter_ctx *ctx)
{
    TRACE_TP_ARGS(a, ctx);
    return sys_enter_memfd_create_args(a);
}

#if TRACE_KSYSCALL
SEC("kprobe/sys_memfd_create")
int trace_ksys_memfd_create(struct pt_regs *ctx)
{
    TRACE_KSYSCALL_ARGS(a, ctx);
    return sys_enter_memfd_create_args(a);
}
#endif

/* ── dup3(): file descriptor duplication ─────────────────────────────────── */
static __always_inline int trace_dup(__u32 oldfd, __u32 newfd, __u32 call)
{
    if (!should_trace(TRACE_EVENT_DUP, SEV_MEDIUM))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_DUP, SEV_MEDIUM);
    if (!evt) return 0;

    evt->detail = oldfd;
    evt->flags  = newfd; /* 0/1/2 */
    trace_mark_call(evt, call);

    bump_stat(TRACE_EVENT_DUP);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_dup3")
int trace_sys_enter_dup3(struct syscall_enter_ctx *ctx)
{
    /* dup2/dup3 to stdin/stdout/stderr can be used for shell redirects */
    if ((__u32)ctx->args[1] > 2) return 0; /* only care about 0/1/2 */
    return trace_dup(ctx->args[0], ctx->args[1], 0);
}

/* Every shell redirect is a dup2, so only a network socket that becomes a
 * standard stream is recorded, and not when sshd or systemd hands a connection
 * to the program it starts. */
SEC("tracepoint/syscalls/sys_enter_dup2")
int trace_sys_enter_dup2(struct syscall_enter_ctx *ctx)
{
    if ((__u32)ctx->args[1] > 2 || !trace_fd_is_inet(ctx->args[0]))
        return 0;
    struct task_struct *task = (void *)bpf_get_current_task();
    if (is_protected_tgid(bpf_get_current_pid_tgid() >> 32,
                          BPF_CORE_READ(task, group_leader, start_boottime)))
        return 0;
    return trace_dup(ctx->args[0], ctx->args[1], TRACE_CALL_DUP2);
}

#if TRACE_KSYSCALL
/* ── 32-bit and x32 system calls ───────────────────────────────────────────
 * Each has a dispatcher of its own in the kernel, so a kprobe there costs a 64-bit
 * call nothing. The first such call of a process is recorded, as a prctl event (it
 * chose how it talks to the kernel): MEDIUM when the program is a 64-bit one, which
 * has no ordinary reason to use them. */
static __always_inline int trace_abi32(struct pt_regs *ctx)
{
    struct task_struct *task = (void *)bpf_get_current_task();
    /* An exec counts as another process. */
    __u64 program = BPF_CORE_READ(task, group_leader, start_boottime) + BPF_CORE_READ(task, self_exec_id);
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    __u64 *seen = bpf_map_lookup_elem(&trace_abi32_seen, &tgid);
    if (seen && *seen == program)
        return 0;
    bpf_map_update_elem(&trace_abi32_seen, &tgid, &program, BPF_ANY);

    /* Of a 32-bit or x32 program the addresses end below 4 GiB. The code segment of
     * the call does not tell: a 64-bit program can switch to the 32-bit one. */
    __u32 sev = BPF_CORE_READ(task, mm, task_size) >> 32 ? SEV_MEDIUM : SEV_LOW;
    if (!should_trace(TRACE_EVENT_PRCTL, sev))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_PRCTL, sev);
    if (!evt) return 0;

    struct pt_regs *regs = (struct pt_regs *)ctx->di;
    evt->flags = (__u32)BPF_CORE_READ(regs, orig_ax);
    trace_mark_call(evt, TRACE_CALL_ABI32);

    bump_stat(TRACE_EVENT_PRCTL);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}

/* The IDs of an old call, of 16 bits, as the later one takes them. */
static __always_inline void trace_ids16(__u64 *id, int n)
{
#pragma clang loop unroll(full)
    for (int i = 0; i < n; i++)
        id[i] = (__u16)id[i] == 0xffff ? TRACE_ID_KEEP : (__u16)id[i];
}

/* The calls of a 32-bit program that run, delete, rename or link a file, change its owner or
 * its mode, or change the IDs of the program, by their i386 number. The kernel takes the
 * lower half of each register. */
static __always_inline int trace_ia32(struct pt_regs *ctx)
{
    struct pt_regs *regs = (struct pt_regs *)ctx->di;
    __u64 a[5] = { (__u32)BPF_CORE_READ(regs, bx), (__u32)BPF_CORE_READ(regs, cx),
                   (__u32)BPF_CORE_READ(regs, dx), (__u32)BPF_CORE_READ(regs, si),
                   (__u32)BPF_CORE_READ(regs, di) };
    trace_abi32(ctx);
    switch ((__u32)BPF_CORE_READ(regs, orig_ax)) {
    case 11: /* execve */
        return sys_enter_execve_args(a, TRACE_CALL_IA32);
    case 358: /* execveat */
        return sys_enter_execveat_args(a, TRACE_CALL_IA32);
    case 10: /* unlink */
        return trace_unlink_path(TRACE_AT_FDCWD, (const char *)a[0], 0, TRACE_CALL_IA32);
    case 301: /* unlinkat */
        return trace_unlink_path(a[0], (const char *)a[1], a[2], TRACE_CALL_IA32);
    case 38: /* rename */
        return trace_rename_paths(TRACE_AT_FDCWD, (const char *)a[0], TRACE_AT_FDCWD,
                                  (const char *)a[1], 0, TRACE_CALL_IA32);
    case 302: /* renameat */
        return trace_rename_paths(a[0], (const char *)a[1], a[2], (const char *)a[3], 0,
                                  TRACE_CALL_IA32);
    case 353: /* renameat2 */
        return trace_rename_paths(a[0], (const char *)a[1], a[2], (const char *)a[3], a[4],
                                  TRACE_CALL_IA32);
    case 9: /* link */
        return sys_enter_link_args(a);
    case 303: /* linkat */
        return sys_enter_linkat_args(a);
    case 83: /* symlink */
        return sys_enter_symlink_args(a);
    case 304: /* symlinkat */
        return sys_enter_symlinkat_args(a);
    case 15: /* chmod */
        return trace_chmod_path(TRACE_AT_FDCWD, (const char *)a[0], a[1], TRACE_CALL_IA32);
    case 306: /* fchmodat */
    case 452: /* fchmodat2 */
        return trace_chmod_path(a[0], (const char *)a[1], a[2], TRACE_CALL_IA32);
    case 94: /* fchmod */
        return trace_fchmod(a[0], a[1]);
    case 182: /* chown, 16 bits */
        trace_ids16(a + 1, 2); /* fall through */
    case 212: /* chown */
        return trace_chown_path(TRACE_AT_FDCWD, (const char *)a[0], a[1], a[2], TRACE_CALL_CHOWN, 1);
    case 16: /* lchown, 16 bits */
        trace_ids16(a + 1, 2); /* fall through */
    case 198: /* lchown */
        return trace_chown_path(TRACE_AT_FDCWD, (const char *)a[0], a[1], a[2], TRACE_CALL_LCHOWN, 1);
    case 298: /* fchownat */
        return trace_chown_path(a[0], (const char *)a[1], a[2], a[3], TRACE_CALL_IA32, 1);
    case 95: /* fchown, 16 bits */
        trace_ids16(a + 1, 2); /* fall through */
    case 207: /* fchown */
        return trace_fchown(a[0], a[1], a[2]);
    case 23: /* setuid, 16 bits */
        trace_ids16(a, 1); /* fall through */
    case 213: /* setuid */
        return trace_setuid(a[0], TRACE_CALL_IA32);
    case 46: /* setgid, 16 bits */
        trace_ids16(a, 1); /* fall through */
    case 214: /* setgid */
        return trace_setgid(a[0], TRACE_CALL_IA32);
    case 70: /* setreuid, 16 bits */
        trace_ids16(a, 2); /* fall through */
    case 203: /* setreuid */
        return trace_set_uids(a[0], a[1], TRACE_ID_KEEP, TRACE_CALL_SETREUID);
    case 71: /* setregid, 16 bits */
        trace_ids16(a, 2); /* fall through */
    case 204: /* setregid */
        return trace_set_gids(a[0], a[1], TRACE_ID_KEEP, TRACE_CALL_SETREGID);
    case 164: /* setresuid, 16 bits */
        trace_ids16(a, 3); /* fall through */
    case 208: /* setresuid */
        return trace_set_uids(a[0], a[1], a[2], TRACE_CALL_SETRESUID);
    case 170: /* setresgid, 16 bits */
        trace_ids16(a, 3); /* fall through */
    case 210: /* setresgid */
        return trace_set_gids(a[0], a[1], a[2], TRACE_CALL_SETRESGID);
    }
    return 0;
}

SEC("kprobe/ia32_sys_call")
int trace_ia32_sys_call(struct pt_regs *ctx)
{
    return trace_ia32(ctx);
}

/* The 32-bit functions of the traced calls (ia32Syscalls), for a kernel that allows no
 * probe on the dispatcher. */
SEC("kprobe.multi")
int trace_ia32_sys_functions(struct pt_regs *ctx)
{
    return trace_ia32(ctx);
}

SEC("kprobe/x32_sys_call")
int trace_x32_sys_call(struct pt_regs *ctx)
{
    return trace_abi32(ctx);
}
#endif

/* ── pipe2(): pipe creation ──────────────────────────────────────────────── */
SEC("tracepoint/syscalls/sys_enter_pipe2")
int trace_sys_enter_pipe2(struct syscall_enter_ctx *ctx)
{
    if (!should_trace(TRACE_EVENT_PIPE, SEV_INFO))
        return 0;

    struct wafio_event *evt = new_event(TRACE_EVENT_PIPE, SEV_INFO);
    if (!evt) return 0;

    /* args[0]=pipefd, args[1]=flags */
    evt->flags = (__u32)ctx->args[1];

    bump_stat(TRACE_EVENT_PIPE);
    enforce_check(evt);
    submit_event(evt);
    return 0;
}
