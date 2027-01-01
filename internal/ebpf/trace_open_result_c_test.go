package ebpf

import (
	"strings"
	"testing"
)

// The open event waits for its result (trace_open_submit, trace_open_exit,
// trace_open_release of wafio_trace.c), compiled natively with the maps and the
// rings mocked: pending map of three elements, shared ring of three records,
// kill-candidate ring of two. The verifier and the kernel are covered in the
// lab.
func TestTraceOpenResultPending(t *testing.T) {
	out := tracePriorityHarness(t, `
static void enter_open_kind(const char *path, __u32 sev, __u32 action, __u32 kind) {
  struct wafio_event e = { TRACE_EVENT_OPEN, sev, action, 0, "" };
  strncpy(e.filename, path, TRACE_FILENAME_LEN - 1);
  trace_open_release_stale(); /* the first step of trace_open_path */
  trace_open_submit(&e, kind);
}
static void enter_open(const char *path, __u32 sev) {
  enter_open_kind(path, sev, TRACE_ACTION_MONITOR, TRACE_OPEN_KIND_OPENAT);
}
static void setup(int defer) {
  reset();
  cfg0.enabled = 1; cfg0.event_mask_lo = 0xffffffffu; cfg0.min_severity = SEV_INFO;
  memset(&ctl0, 0, sizeof ctl0); memset(rules, 0, sizeof rules);
  open_ctl0.defer = defer; current_tid = 100;
}
int main(void) {
  /* One event per open, leaving when the open returns, with its result. */
  setup(1);
  enter_open("/etc/hostname", SEV_INFO);
  EXPECT(trace_events.n == 0 && pending_count() == 1, "an open was exported before it returned");
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 7);
  EXPECT(trace_events.n == 1 && trace_events.ret[0] == 7, "result of a successful open lost");
  EXPECT(trace_events.flags[0] & TRACE_EVT_OPEN_RESULT, "result not marked");
  EXPECT(trace_events.aux[0] == 0, "the kind of the open leaked into the event");
  EXPECT(pending_count() == 0 && open_stats[TRACE_OPEN_RESULT] == 1, "pending open not released");
  enter_open("/etc/shadow", SEV_INFO);
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, -13);
  EXPECT(trace_events.n == 2 && trace_events.ret[1] == -13 && (trace_events.flags[1] & TRACE_EVT_OPEN_RESULT), "denied open lost its errno");
  enter_open("/home/u/.ssh/id_rsa", SEV_INFO);
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, -2);
  EXPECT(trace_events.n == 3 && trace_events.ret[2] == -2 && (trace_events.flags[2] & TRACE_EVT_OPEN_RESULT), "open of a missing file lost its errno");
  /* A thread with nothing pending (an open traced before the agent armed, or
   * one the kernel shed) exports nothing at exit. */
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 3);
  EXPECT(trace_events.n == 3, "an exit without an open exported an event");

  /* Not armed (older agent, an exit probe that failed to attach): the event
   * leaves at entry as before, without a result. */
  setup(0);
  enter_open("/etc/hostname", SEV_INFO);
  EXPECT(trace_events.n == 1 && pending_count() == 0, "unarmed open was held");
  EXPECT(trace_events.ret[0] == 0 && !(trace_events.flags[0] & TRACE_EVT_OPEN_RESULT), "unarmed open claims a result");
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 5);
  EXPECT(trace_events.n == 1, "exit probe exported an unarmed open twice");

  /* The map is full: the open leaves at entry without a result, the ones
   * already waiting still leave once, with theirs. */
  setup(1);
  for (current_tid = 1; current_tid <= 3; current_tid++) enter_open("/tmp/a", SEV_INFO);
  EXPECT(pending_count() == 3 && trace_events.n == 0, "pending map not filled");
  current_tid = 4;
  enter_open("/tmp/b", SEV_INFO);
  EXPECT(trace_events.n == 1 && trace_events.ret[0] == 0 && !(trace_events.flags[0] & TRACE_EVT_OPEN_RESULT), "open refused by a full map was not exported at entry");
  EXPECT(trace_events.aux[0] == 0, "refused open kept its kind");
  EXPECT(open_stats[TRACE_OPEN_NO_FULL] == 1, "full map not counted");
  trace_events.n = 0;
  for (current_tid = 1; current_tid <= 3; current_tid++) trace_open_exit(TRACE_OPEN_KIND_OPENAT, 10 + (__s64)current_tid);
  EXPECT(trace_events.n == 3 && pending_count() == 0, "waiting opens lost behind a full map");
  EXPECT(trace_events.ret[0] == 11 && trace_events.ret[2] == 13, "waiting opens got another thread's result");
  current_tid = 4; trace_open_exit(TRACE_OPEN_KIND_OPENAT, 9);
  EXPECT(trace_events.n == 3, "the open that left at entry left again at exit");

  /* The thread opens again before its exit probe ran: the older open leaves
   * first, without a result, and the new one waits. */
  setup(1);
  enter_open("/tmp/first", SEV_INFO);
  enter_open("/tmp/second", SEV_INFO);
  EXPECT(trace_events.n == 1 && trace_events.ret[0] == 0 && !(trace_events.flags[0] & TRACE_EVT_OPEN_RESULT), "older open not flushed");
  EXPECT(pending_count() == 1 && open_stats[TRACE_OPEN_NO_NEXT] == 1, "older open not counted");
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 4);
  EXPECT(trace_events.n == 2 && trace_events.ret[1] == 4 && (trace_events.flags[1] & TRACE_EVT_OPEN_RESULT), "newer open lost its result");

  /* The next open of the thread is dropped (shed here) after its exit probe
   * missed the first: the first must leave at that entry, so the result of an
   * open nobody recorded cannot land on it. */
  setup(1);
  enter_open("/tmp/first", SEV_INFO);
  trace_events.n = 3; /* shared ring full: INFO file events are shed from here */
  enter_open("/tmp/noise", SEV_INFO);
  EXPECT(shed[TRACE_EVENT_OPEN] == 1, "second open not shed");
  EXPECT(pending_count() == 0 && open_stats[TRACE_OPEN_NO_NEXT] == 1, "stale open kept by a dropped next open");
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 6);
  EXPECT(open_stats[TRACE_OPEN_RESULT] == 0, "result of a dropped open attached to the stale one");

  /* An exit of another kind than the waiting open: the open lost its exit,
   * the result is not its own. */
  setup(1);
  enter_open_kind("/tmp/x", SEV_INFO, TRACE_ACTION_MONITOR, TRACE_OPEN_KIND_OPENAT);
  trace_open_exit(TRACE_OPEN_KIND_CREAT, 8);
  EXPECT(trace_events.n == 1 && trace_events.ret[0] == 0 && !(trace_events.flags[0] & TRACE_EVT_OPEN_RESULT), "result of another syscall attached");
  EXPECT(pending_count() == 0 && open_stats[TRACE_OPEN_NO_NEXT] == 1, "open of another kind not released");
  for (__u32 kind = TRACE_OPEN_KIND_OPENAT; kind <= TRACE_OPEN_KIND_CREAT; kind++) {
    setup(1);
    enter_open_kind("/tmp/x", SEV_INFO, TRACE_ACTION_MONITOR, kind);
    trace_open_exit(kind, 21);
    EXPECT(trace_events.n == 1 && trace_events.ret[0] == 21 && (trace_events.flags[0] & TRACE_EVT_OPEN_RESULT), "exit of its own kind lost");
  }

  /* A full map and a repeated open together: the stale element is released
   * first, so the new open still waits. */
  setup(1);
  for (current_tid = 1; current_tid <= 3; current_tid++) enter_open("/tmp/a", SEV_INFO);
  current_tid = 2; enter_open("/tmp/again", SEV_INFO);
  EXPECT(trace_events.n == 1 && pending_count() == 3 && open_stats[TRACE_OPEN_NO_FULL] == 0, "repeated open on a full map");

  /* The thread exits inside the open: it leaves without a result. */
  setup(1);
  enter_open("/tmp/blocked", SEV_INFO);
  trace_open_flush();
  EXPECT(trace_events.n == 1 && !(trace_events.flags[0] & TRACE_EVT_OPEN_RESULT) && pending_count() == 0, "open of an exiting thread lost");
  EXPECT(open_stats[TRACE_OPEN_NO_EXIT] == 1, "thread exit not counted");
  trace_open_flush();
  EXPECT(trace_events.n == 1, "a thread with nothing pending exported at exit");

  /* A signal ended the open and the kernel runs it again: the exit probe
   * sees a restart code, which is not a result. The open leaves as an attempt
   * and the restart enters as a new open. */
  for (__s64 code = -TRACE_ERESTART_FIRST; code >= -TRACE_ERESTART_LAST; code--) {
    setup(1);
    enter_open("/etc/shadow", SEV_HIGH);
    trace_open_exit(TRACE_OPEN_KIND_OPENAT, code);
    EXPECT(trace_events.n == 1 && trace_events.ret[0] == 0 && !(trace_events.flags[0] & TRACE_EVT_OPEN_RESULT), "restart code reported as a result");
    EXPECT(pending_count() == 0 && open_stats[TRACE_OPEN_NO_RESTART] == 1 && open_stats[TRACE_OPEN_RESULT] == 0, "restarted open not counted");
    enter_open("/etc/shadow", SEV_HIGH);
    trace_open_exit(TRACE_OPEN_KIND_OPENAT, 5);
    EXPECT(trace_events.n == 2 && trace_events.ret[1] == 5 && (trace_events.flags[1] & TRACE_EVT_OPEN_RESULT), "restarted open lost its real result");
  }
  /* Errnos next to the restart codes are results. */
  setup(1);
  enter_open("/tmp/x", SEV_INFO);
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, -(__s64)(TRACE_ERESTART_FIRST - 1));
  EXPECT(trace_events.n == 1 && (trace_events.flags[0] & TRACE_EVT_OPEN_RESULT) && trace_events.ret[0] == -511, "errno below the restart codes dropped");
  setup(1);
  enter_open("/tmp/x", SEV_INFO);
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, -(__s64)(TRACE_ERESTART_LAST + 1));
  EXPECT(trace_events.n == 1 && (trace_events.flags[0] & TRACE_EVT_OPEN_RESULT) && trace_events.ret[0] == -517, "errno above the restart codes dropped");

  /* A kill candidate does not wait: a userspace Kill policy must be able to
   * act while a slow open is still blocked. It leaves on the priority ring at
   * entry, without a result. */
  setup(1);
  ctl0.attached = 1; rules[3].enabled = 1; rules[3].min_severity = SEV_HIGH;
  enter_open("/etc/shadow", SEV_HIGH);
  EXPECT(trace_priority_events.n == 1 && trace_events.n == 0 && pending_count() == 0, "candidate held for its result");
  EXPECT(!(trace_priority_events.flags[0] & TRACE_EVT_OPEN_RESULT) && trace_priority_events.ret[0] == 0, "candidate claims a result");
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, -2);
  EXPECT(trace_priority_events.n == 1 && trace_events.n == 0, "candidate exported again at exit");
  /* below the policy's severity it is an ordinary open and waits */
  enter_open("/etc/hostname", SEV_INFO);
  EXPECT(trace_priority_events.n == 1 && pending_count() == 1, "ordinary open not held next to a Kill policy");
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 3);
  EXPECT(trace_events.n == 1 && trace_events.ret[0] == 3, "ordinary open lost its result next to a Kill policy");

  /* A kernel Kill acts at entry and the process dies when the syscall ends:
   * the event leaves at once, without a result, with or without the priority
   * ring (the signal is accepted or refused either way). */
  for (int attached = 0; attached <= 1; attached++) {
    setup(1);
    ctl0.attached = attached;
    enter_open_kind("/etc/shadow", SEV_HIGH, TRACE_ACTION_KILL, TRACE_OPEN_KIND_OPENAT);
    EXPECT(pending_count() == 0 && trace_priority_events.n + trace_events.n == 1, "kernel Kill open held for its result");
    __u32 fl = attached ? trace_priority_events.flags[0] : trace_events.flags[0];
    __s64 rv = attached ? trace_priority_events.ret[0] : trace_events.ret[0];
    EXPECT(!(fl & TRACE_EVT_OPEN_RESULT) && rv == 0, "kernel Kill open claims a result");
    trace_open_exit(TRACE_OPEN_KIND_OPENAT, 3);
    EXPECT(trace_priority_events.n + trace_events.n == 1, "kernel Kill open exported again at exit");
  }
  /* The other actions wait: an Alert open shows the errno of the open. */
  setup(1);
  enter_open_kind("/etc/shadow", SEV_HIGH, TRACE_ACTION_ALERT, TRACE_OPEN_KIND_OPENAT);
  EXPECT(pending_count() == 1, "alert open not held");
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, -1);
  EXPECT(trace_events.n == 1 && trace_events.ret[0] == -1 && (trace_events.flags[0] & TRACE_EVT_OPEN_RESULT), "alert open lost its errno");

  /* kind 0: the exit probe of this open will not run (x32 task on a kprobe
   * twin). It leaves at entry like an unarmed open, and does not disturb a
   * later open of the thread. */
  setup(1);
  enter_open_kind("/tmp/x32", SEV_INFO, TRACE_ACTION_MONITOR, 0);
  EXPECT(trace_events.n == 1 && pending_count() == 0, "open without an exit probe was held");
  EXPECT(!(trace_events.flags[0] & TRACE_EVT_OPEN_RESULT) && trace_events.ret[0] == 0, "open without an exit probe claims a result");
  enter_open("/tmp/native", SEV_INFO);
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 4);
  EXPECT(trace_events.n == 2 && trace_events.ret[1] == 4, "open after an x32 open lost its result");

  /* What the kernel dropped before stays dropped: never held, never exported. */
  setup(1);
  trace_events.n = 3; /* shared ring full: INFO file events are shed */
  enter_open("/tmp/noise", SEV_INFO);
  EXPECT(pending_count() == 0 && shed[TRACE_EVENT_OPEN] == 1, "shed open was held");
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 3);
  EXPECT(trace_events.n == 3, "shed open exported at exit");
  setup(1);
  cfg0.event_mask_lo = ~(1u << (TRACE_EVENT_OPEN - 1));
  enter_open("/tmp/masked", SEV_INFO);
  EXPECT(pending_count() == 0 && trace_events.n == 0, "masked open was held");
  printf("ok\n");
  return failures != 0;
}
`)
	if !strings.Contains(out, "ok") {
		t.Fatal(out)
	}
}

// The open a policy with full coverage may be matched on by its file: the event takes the
// path of the file while the kernel opens it, and a kill candidate leaves right then.
func TestTraceOpenTakesTheFile(t *testing.T) {
	out := tracePriorityHarness(t, `
static void setup(void) {
  reset();
  cfg0.enabled = 1; cfg0.event_mask_lo = 0xffffffffu; cfg0.min_severity = SEV_INFO;
  memset(rules, 0, sizeof rules);
  ctl0.attached = 1; ctl0.open_names = 1; names[0] = name_hash("shadow"); nameval[0] = 1; nnames = 1;
  open_ctl0.defer = 1 | TRACE_OPEN_FILE; current_tid = 100;
}
static void enter(const char *path, __u32 proc_flags, int mapped) {
  struct wafio_event e = { TRACE_EVENT_OPEN, SEV_INFO, TRACE_ACTION_MONITOR, 0, "", 0, proc_flags };
  page_mapped = mapped;
  trace_open_release_stale();
  trace_open_enter(&e, path, TRACE_OPEN_KIND_OPENAT);
  page_mapped = 1;
}
/* What trace_opened_file does when the event of the open waits. */
static void reach(const char *path) {
  struct wafio_event file = { TRACE_EVENT_OPEN };
  strncpy(file.filename, path, TRACE_FILENAME_LEN - 1);
  __u64 key = current_tid;
  struct wafio_event *pend = bpf_map_lookup_elem(&trace_open_pending, &key);
  if (pend) trace_open_take_file(pend, &file, path[0] ? 0 : TRACE_EVT_NAMELESS);
}
int main(void) {
  struct ring *shared = &trace_events, *priority = &trace_priority_events;

  setup();
  enter("/etc/shadow", 0, 1);
  EXPECT(shared->n + priority->n == 0 && pending_count() == 1, "a kill candidate did not wait for its file");
  reach("/etc/shadow");
  EXPECT(priority->n == 1 && shared->n == 0 && pending_count() == 0, "a kill candidate stayed after its file was known");
  EXPECT(priority->file[0][0] == 0 && (priority->flags[0] & TRACE_EVT_FILE) && !(priority->flags[0] & TRACE_EVT_OPEN_RESULT) && priority->aux[0] == 0, "a file under the path of the call");
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 3);
  EXPECT(priority->n == 1 && shared->n == 0, "a kill candidate left twice");

  setup();
  enter("/etc/shadow", 0, 1);
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, -13);
  EXPECT(priority->n == 1 && shared->n == 0 && priority->ret[0] == -13 && priority->aux[0] == 0, "a kill candidate that reached no file is not on its ring");
  setup();
  enter("/etc/shadow", 0, 1);
  trace_open_flush();
  EXPECT(priority->n == 1 && shared->n == 0 && pending_count() == 0, "a kill candidate of a dying thread is not on its ring");

  setup();
  enter("/tmp/link", 0, 1);
  strcpy(pending[0].held.evt.comm, "pg_dump");
  pending[0].held.evt.uid = 1000;
  reach("/etc/shadow");
  EXPECT(priority->n == 1 && shared->n == 0 && pending_count() == 0, "a file with a listed name is no kill candidate");
  EXPECT(!strcmp(priority->name[0], "/tmp/link") && !strcmp(priority->file[0], "/etc/shadow"), "the event does not hold both paths");
  EXPECT(!strcmp(kill_asked.comm, "pg_dump") && kill_asked.uid == 1000 && kill_asked.severity == ~0u,
         "the file is not judged by who opens it");

  setup();
  enter("/tmp/link", 0, 1);
  reach("/srv/data");
  reach("/lower/shadow");
  EXPECT(shared->n + priority->n == 0 && pending_count() == 1, "an ordinary open did not wait for its result");
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 5);
  EXPECT(shared->n == 1 && shared->ret[0] == 5 && !strcmp(shared->file[0], "/srv/data"), "result or first file lost");

  setup();
  enter("/srv/data", 0, 1);
  reach("/srv/data");
  reach("/lower/shadow");
  EXPECT(shared->n + priority->n == 0 && pending[0].held.evt.args[0] == 0, "a second file replaced the first, which had the path of the call");

  /* What was in the place of the open before is not its file, reached or not. */
  for (int reached = 0; reached < 2; reached++) {
    setup();
    enter("/srv/data", 0, 1);
    strcpy(pending[0].held.file, "/old");
    if (reached)
      reach("/srv/data");
    trace_open_exit(TRACE_OPEN_KIND_OPENAT, 5);
    EXPECT(shared->n == 1 && !shared->file[0][0], "an open left with the file of another");
  }

  /* Paths are the same when they are up to their end, whatever follows it. */
  for (int end = 0; end < 40; end++) {
    for (int other = 0; other < 40; other++) {
      __u64 a[TRACE_FILENAME_LEN / 8], b[TRACE_FILENAME_LEN / 8];
      memset(a, 'x', sizeof a); ((char *)a)[end] = 0;
      memcpy(b, a, sizeof b); ((char *)b)[other] = 'y';
      EXPECT(trace_same_path((char *)a, (char *)b) == (other > end), "paths compared wrong");
    }
  }

  /* The directory of a relative path fills args, whole or not. */
  for (int whole = 0; whole < 2; whole++) {
    char args[1024];
    setup();
    enter("link", whole ? TRACE_EVT_DIR : 0, 1);
    memset(args, 'd', sizeof args);
    memcpy(pending[0].held.evt.args, args, sizeof args);
    reach("/srv/data");
    EXPECT(!memcmp(pending[0].held.evt.args, args, sizeof args), "the file overwrote the directory");
    trace_open_exit(TRACE_OPEN_KIND_OPENAT, 5);
    EXPECT(shared->n == 1 && !strcmp(shared->file[0], "/srv/data"), "no file behind a directory");
  }

  setup();
  enter("/proc/self/fd/9", 0, 1);
  reach("");
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 5);
  EXPECT(shared->n == 1 && (shared->flags[0] & TRACE_EVT_NAMELESS) && !shared->file[0][0], "a file without a path is not marked");

  /* The path was unreadable at entry: the open waits for its exit, on the ring its file
   * asks for. */
  setup();
  enter("/tmp/link", 0, 0);
  reach("/etc/shadow");
  EXPECT(shared->n + priority->n == 0 && pending_count() == 1, "an open left before its path was read");
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 5);
  EXPECT(priority->n == 1 && !strcmp(priority->name[0], "/tmp/link") && !strcmp(priority->file[0], "/etc/shadow"), "a late path lost its file or its ring");
  setup();
  cfg0.min_severity = SEV_HIGH;
  enter("/tmp/link", 0, 0);
  reach("/srv/data");
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 5);
  EXPECT(shared->n + priority->n == 0 && pending_count() == 0, "an open below the floor left with its file");
  setup();
  cfg0.min_severity = SEV_HIGH;
  enter("/tmp/link", 0, 0);
  reach("/etc/shadow");
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 5);
  EXPECT(priority->n == 1, "a kill candidate below the floor did not leave with its late path");
  if (!failures) printf("ok\n");
  return failures != 0;
}
`)
	if !strings.Contains(out, "ok") {
		t.Fatal(out)
	}
}

// An open whose path the entry could not read (the page is not mapped yet, and
// bpf_probe_read_user_str cannot fault one in) waits for its exit probe, which
// reads the path again, then sets severity, enforcement and route from it. Every
// such open carries TRACE_EVT_PATH_LATE, whether the path came back or not. It
// is trace_open_enter, trace_open_exit and trace_open_late_path of
// wafio_trace.c, compiled natively like TestTraceOpenResultPending.
func TestTraceOpenPathReadAtExit(t *testing.T) {
	out := tracePriorityHarness(t, `
static void setup(int defer) {
  reset();
  cfg0.enabled = 1; cfg0.event_mask_lo = 0xffffffffu; cfg0.min_severity = SEV_INFO;
  memset(&ctl0, 0, sizeof ctl0); memset(rules, 0, sizeof rules); nnames = 0;
  open_ctl0.defer = defer; current_tid = 100;
}
/* trace_open_path after its event is built: the entry probe of an open of
 * flags, the page of path mapped or not. */
static void enter(const char *path, __u32 flags, int mapped, __u32 kind) {
  struct wafio_event e = { TRACE_EVENT_OPEN, SEV_INFO, TRACE_ACTION_MONITOR, flags, "" };
  page_mapped = mapped;
  trace_open_release_stale();
  trace_open_enter(&e, path, kind);
}
static int exported(void) { return trace_events.n + trace_priority_events.n; }
int main(void) {
  /* A readable path is read at entry and never waits for it. */
  setup(1);
  enter("/etc/shadow", 0, 1, TRACE_OPEN_KIND_OPENAT);
  EXPECT(pending_count() == 1 && pending[0].held.evt.ret_val == 0, "a readable path was held for a reread");
  EXPECT(!(pending[0].held.evt.proc_flags & TRACE_EVT_PATH_LATE), "a readable path was marked late");
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 4);
  EXPECT(trace_events.n == 1 && strcmp(trace_events.name[0], "/etc/shadow") == 0 && trace_events.sev[0] == SEV_HIGH, "readable open lost its path");
  EXPECT(!(trace_events.flags[0] & TRACE_EVT_PATH_LATE), "a path read at entry was marked late");

  /* An unreadable path: the open waits, nothing is decided at entry, and the
   * exit reads the path where the page is mapped. */
  setup(1);
  enter("/etc/hostname", 0, 0, TRACE_OPEN_KIND_OPENAT);
  EXPECT(exported() == 0 && pending_count() == 1, "open with an unreadable path was not held");
  EXPECT(enforce_calls == 0, "enforcement ran before the path was known");
  EXPECT(pending[0].held.evt.ret_val != 0, "the user pointer was not kept");
  page_mapped = 1;
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 9);
  EXPECT(trace_events.n == 1 && strcmp(trace_events.name[0], "/etc/hostname") == 0, "path not read at exit");
  EXPECT(trace_events.ret[0] == 9 && (trace_events.flags[0] & TRACE_EVT_OPEN_RESULT), "late path lost the result");
  EXPECT(trace_events.aux[0] == 0, "the kind leaked into the late event");
  EXPECT(trace_events.flags[0] & TRACE_EVT_PATH_LATE, "a path read at exit was not marked");
  EXPECT(pending_count() == 0 && open_stats[TRACE_OPEN_RESULT] == 1, "late open not released");

  /* The path sets the severity, which sets the route: a sensitive path the
   * entry could not see passes the severity floor that an INFO open would not. */
  setup(1);
  cfg0.min_severity = SEV_HIGH;
  enter("/etc/shadow", 0, 0, TRACE_OPEN_KIND_OPENAT);
  EXPECT(exported() == 0 && pending_count() == 1, "sensitive open with an unreadable path was shed at entry");
  page_mapped = 1;
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 3);
  EXPECT(trace_events.n == 1 && trace_events.sev[0] == SEV_HIGH && strcmp(trace_events.name[0], "/etc/shadow") == 0, "late /etc/shadow not HIGH");
  setup(1);
  cfg0.min_severity = SEV_HIGH;
  enter("/tmp/x", 0, 0, TRACE_OPEN_KIND_OPENAT);
  page_mapped = 1;
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 3);
  EXPECT(exported() == 0 && pending_count() == 0, "an INFO open below the floor left at exit");
  setup(1);
  enter("/etc/passwd", 01, 0, TRACE_OPEN_KIND_OPENAT);
  page_mapped = 1;
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 3);
  EXPECT(trace_events.n == 1 && trace_events.sev[0] == SEV_HIGH, "late write to /etc/passwd not HIGH");
  setup(1);
  enter("/proc/sys/kernel/core_pattern", 01, 0, TRACE_OPEN_KIND_OPENAT);
  page_mapped = 1;
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 3);
  EXPECT(trace_events.n == 1 && trace_events.sev[0] == SEV_MEDIUM, "late write under /proc not MEDIUM");

  /* The kernel Kill rule judges the late path too, once, at exit. */
  setup(1);
  kernel_kill_min = SEV_HIGH;
  enter("/etc/shadow", 0, 0, TRACE_OPEN_KIND_OPENAT);
  page_mapped = 1;
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, -13);
  EXPECT(enforce_calls == 1 && trace_events.n == 1 && trace_events.act[0] == TRACE_ACTION_KILL, "kernel Kill missed the late path");
  EXPECT(trace_events.ret[0] == -13 && (trace_events.flags[0] & TRACE_EVT_OPEN_RESULT), "killed late open lost its result");

  /* A name a userspace Kill policy waits for reaches the priority ring at exit. */
  setup(1);
  ctl0.attached = 1; ctl0.open_names = 1;
  names[0] = name_hash("shadow"); nnames = 1;
  enter("/etc/shadow", 0, 0, TRACE_OPEN_KIND_OPENAT);
  EXPECT(exported() == 0, "candidate with an unreadable path left at entry");
  page_mapped = 1;
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, 3);
  EXPECT(trace_priority_events.n == 1 && trace_events.n == 0 && strcmp(trace_priority_events.name[0], "/etc/shadow") == 0, "late candidate not on the priority ring");

  /* A path that stays unreadable at exit (a bad address) leaves empty, with its result. */
  setup(1);
  enter("/etc/shadow", 0, 0, TRACE_OPEN_KIND_OPENAT);
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, -14);
  EXPECT(trace_events.n == 1 && trace_events.name[0][0] == 0 && trace_events.ret[0] == -14, "unreadable path at exit not exported empty");
  EXPECT(trace_events.flags[0] & TRACE_EVT_PATH_LATE, "an empty path at exit was not marked as lost");

  /* An open that cannot wait leaves at entry with an empty path and no
   * pointer, marked: nothing else on the event says the path was lost. */
  setup(0);
  enter("/etc/shadow", 0, 0, TRACE_OPEN_KIND_OPENAT);
  EXPECT(trace_events.n == 1 && pending_count() == 0 && trace_events.name[0][0] == 0 && trace_events.ret[0] == 0, "unarmed open with an unreadable path");
  EXPECT(trace_events.flags[0] & TRACE_EVT_PATH_LATE, "unarmed open lost its path unmarked");
  setup(1);
  enter("/etc/shadow", 0, 0, 0);
  EXPECT(trace_events.n == 1 && pending_count() == 0 && trace_events.ret[0] == 0, "open without an exit probe was held for its path");
  EXPECT(trace_events.flags[0] & TRACE_EVT_PATH_LATE, "open without an exit probe lost its path unmarked");
  setup(1);
  for (current_tid = 1; current_tid <= 3; current_tid++) enter("/tmp/a", 0, 0, TRACE_OPEN_KIND_OPENAT);
  current_tid = 4;
  enter("/tmp/b", 0, 0, TRACE_OPEN_KIND_OPENAT);
  EXPECT(trace_events.n == 1 && trace_events.ret[0] == 0 && trace_events.aux[0] == 0 && open_stats[TRACE_OPEN_NO_FULL] == 1, "refused open leaked its pointer or kind");
  EXPECT(trace_events.name[0][0] == 0 && (trace_events.flags[0] & TRACE_EVT_PATH_LATE), "open refused by a full map lost its path unmarked");
  setup(1);
  enter(NULL, 0, 1, TRACE_OPEN_KIND_OPENAT);
  EXPECT(pending_count() == 1 && pending[0].held.evt.ret_val == 0, "a NULL path was held for a reread");
  EXPECT(pending[0].held.evt.proc_flags & TRACE_EVT_PATH_LATE, "a NULL path was not marked");
  setup(1);
  enter("", 0, 1, TRACE_OPEN_KIND_OPENAT);
  EXPECT(pending_count() == 1 && pending[0].held.evt.ret_val == 0, "an empty path was held for a reread");
  EXPECT(!(pending[0].held.evt.proc_flags & TRACE_EVT_PATH_LATE), "an empty path that read fine was marked");

  /* An open that waited for its path and loses its exit (the thread went on or
   * exited) leaves with an empty path and no result, marked, and never
   * exports the user pointer. */
  for (int how = 0; how < 2; how++) {
    setup(1);
    enter("/etc/shadow", 0, 0, TRACE_OPEN_KIND_OPENAT);
    page_mapped = 1;
    if (how == 0) trace_open_release_stale();
    if (how == 1) trace_open_flush();
    EXPECT(trace_events.n == 1 && trace_events.ret[0] == 0 && !(trace_events.flags[0] & TRACE_EVT_OPEN_RESULT), "open that lost its exit leaked a pointer or a result");
    EXPECT(trace_events.name[0][0] == 0 && (trace_events.flags[0] & TRACE_EVT_PATH_LATE), "open that lost its exit and its path was not marked");
    EXPECT(open_stats[how == 0 ? TRACE_OPEN_NO_NEXT : TRACE_OPEN_NO_EXIT] == 1, "open that lost its exit not counted");
    EXPECT(pending_count() == 0, "open that lost its exit stayed pending");
  }

  /* A restart code at the exit of an open that waited for its path: the syscall
   * has mapped the page, so the open leaves with its path and no result, as one
   * whose path was read at entry does. A signal handler may turn the restart
   * into EINTR, and then nothing enters again to report the path. */
  for (__s64 code = -TRACE_ERESTART_FIRST; code >= -TRACE_ERESTART_LAST; code--) {
    setup(1);
    enter("/etc/shadow", 0, 0, TRACE_OPEN_KIND_OPENAT);
    page_mapped = 1;
    trace_open_exit(TRACE_OPEN_KIND_OPENAT, code);
    EXPECT(trace_events.n == 1 && strcmp(trace_events.name[0], "/etc/shadow") == 0 && trace_events.sev[0] == SEV_HIGH, "restarted open lost its path");
    EXPECT(trace_events.ret[0] == 0 && !(trace_events.flags[0] & TRACE_EVT_OPEN_RESULT), "restart code reported as a result");
    EXPECT(trace_events.flags[0] & TRACE_EVT_PATH_LATE, "a path read at a restart exit was not marked");
    EXPECT(trace_events.aux[0] == 0 && pending_count() == 0, "restarted open leaked its kind or stayed pending");
    EXPECT(open_stats[TRACE_OPEN_NO_RESTART] == 1 && open_stats[TRACE_OPEN_RESULT] == 0, "restarted open not counted");
    enter("/etc/shadow", 0, 1, TRACE_OPEN_KIND_OPENAT);
    trace_open_exit(TRACE_OPEN_KIND_OPENAT, 5);
    EXPECT(trace_events.n == 2 && trace_events.ret[1] == 5 && (trace_events.flags[1] & TRACE_EVT_OPEN_RESULT), "restarted open lost its real result");
    EXPECT(!(trace_events.flags[1] & TRACE_EVT_PATH_LATE), "the open that entered again was marked late");
  }
  /* The path decides the route at a restart exit too. */
  setup(1);
  ctl0.attached = 1; ctl0.open_names = 1;
  names[0] = name_hash("shadow"); nnames = 1;
  enter("/etc/shadow", 0, 0, TRACE_OPEN_KIND_OPENAT);
  page_mapped = 1;
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, -TRACE_ERESTART_FIRST);
  EXPECT(trace_priority_events.n == 1 && trace_events.n == 0 && strcmp(trace_priority_events.name[0], "/etc/shadow") == 0, "restarted candidate not on the priority ring");
  EXPECT(!(trace_priority_events.flags[0] & TRACE_EVT_OPEN_RESULT) && open_stats[TRACE_OPEN_NO_RESTART] == 1, "restarted candidate claims a result or is not counted");
  setup(1);
  kernel_kill_min = SEV_HIGH;
  enter("/etc/shadow", 0, 0, TRACE_OPEN_KIND_OPENAT);
  page_mapped = 1;
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, -TRACE_ERESTART_FIRST);
  EXPECT(enforce_calls == 1 && trace_events.n == 1 && trace_events.act[0] == TRACE_ACTION_KILL, "kernel Kill missed the path at a restart exit");
  EXPECT(!(trace_events.flags[0] & TRACE_EVT_OPEN_RESULT), "restarted Kill open claims a result");
  /* A path that stays unreadable leaves empty and marked. */
  setup(1);
  enter("/etc/shadow", 0, 0, TRACE_OPEN_KIND_OPENAT);
  trace_open_exit(TRACE_OPEN_KIND_OPENAT, -TRACE_ERESTART_FIRST);
  EXPECT(trace_events.n == 1 && trace_events.name[0][0] == 0 && (trace_events.flags[0] & TRACE_EVT_PATH_LATE), "unreadable path at a restart exit not exported empty and marked");

  /* An open that waited for its path was never routed, so every way it leaves
   * answers to the trace config: a minimum severity above INFO and a mask
   * without open events each keep it off the ring. What is not exported is not
   * counted either, so the counters hold only opens that left. */
  for (int config = 0; config < 2; config++) {
    for (int how = 0; how < 3; how++) {
      setup(1);
      if (config == 0) cfg0.min_severity = SEV_MEDIUM;
      if (config == 1) cfg0.event_mask_lo = ~(1u << (TRACE_EVENT_OPEN - 1));
      enter("/etc/hostname", 0, 0, TRACE_OPEN_KIND_OPENAT);
      EXPECT(pending_count() == 1, "open with an unreadable path was not held");
      page_mapped = 1;
      if (how == 0) trace_open_release_stale();
      if (how == 1) trace_open_flush();
      if (how == 2) trace_open_exit(TRACE_OPEN_KIND_OPENAT, -TRACE_ERESTART_FIRST);
      EXPECT(exported() == 0, "open that left without its path bypassed the trace config");
      EXPECT(pending_count() == 0, "open dropped by the trace config stayed pending");
      EXPECT(open_stats[TRACE_OPEN_NO_NEXT] + open_stats[TRACE_OPEN_NO_EXIT] + open_stats[TRACE_OPEN_NO_RESTART] + open_stats[TRACE_OPEN_RESULT] == 0, "open dropped by the trace config was counted");
    }
  }
  printf("ok\n");
  return failures != 0;
}
`)
	if !strings.Contains(out, "ok") {
		t.Fatal(out)
	}
}

// The first thing an open entry does is release the open its thread left
// waiting; a drop decision before that would keep the stale event alive for the
// next open that is traced.
func TestTraceOpenPathReleasesStaleFirst(t *testing.T) {
	body := bpfSourceHelper(t, "wafio_trace.c", "trace_open_path")
	release := strings.Index(body, "trace_open_release_stale()")
	for _, drop := range []string{"should_trace(", "new_event(", "trace_open_enter("} {
		at := strings.Index(body, drop)
		if at < 0 {
			t.Fatalf("trace_open_path no longer calls %s", drop)
		}
		if release < 0 || release > at {
			t.Errorf("trace_open_path reaches %s before releasing the thread's waiting open", drop)
		}
	}
}
