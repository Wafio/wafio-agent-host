package ebpf

import "testing"

// trace_running_call tells a call of a program, 64-bit or 32-bit, from a kernel thread and
// from what runs after the call, on kernels with the helper for the saved registers and on
// those without.
func TestTraceRunningCall(t *testing.T) {
	out := runNativeC(t, "trace_running_call", runningCallHarness(t)+`
int main(void) {
  static const struct { const char *name; unsigned long cs, nr; long ax; int runs; __u64 call; __u32 fd; } cases[] = {
    { "64-bit sendmsg", 0x33, TRACE_NR_SENDMSG, -38, 1, TRACE_NR_SENDMSG, 5 },
    { "64-bit accept4", 0x33, TRACE_NR_ACCEPT4, -38, 1, TRACE_NR_ACCEPT4, 5 },
    { "64-bit connect", 0x33, TRACE_NR_CONNECT, -38, 1, TRACE_NR_CONNECT, TRACE_NO_FD },
    { "32-bit program", 0x23, 102, -38, 1, 102, TRACE_NO_FD },
    { "sendmsg that has its result", 0x33, TRACE_NR_SENDMSG, 1, 1, TRACE_NO_CALL, TRACE_NO_FD },
    { "sendmsg that failed", 0x33, TRACE_NR_SENDMSG, -11, 1, TRACE_NO_CALL, TRACE_NO_FD },
    { "worker started by a sendmsg", 0x33, TRACE_NR_SENDMSG, 0, 1, TRACE_NO_CALL, TRACE_NO_FD },
    { "kernel thread", 0x10, TRACE_NR_SENDMSG, -38, 0, 0, 0 },
    { "kernel thread without registers", 0, 0, 0, 0, 0, 0 },
  };
  for (has_helper = 0; has_helper < 2; has_helper++)
    for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
      struct trace_running c = { 0, 0 };
      *saved = (struct pt_regs){ 5, cases[i].ax, cases[i].nr, cases[i].cs };
      int runs = trace_running_call(&c);
      if (runs != cases[i].runs || c.fd != cases[i].fd || (runs && c.nr != cases[i].call))
        printf("%s, helper %d: runs %d, call %d, fd %d\n", cases[i].name, has_helper, runs, (int)c.nr, (int)c.fd);
    }
  return 0;
}
`)
	if out != "" {
		t.Error(out)
	}
}

// trace_open_asked tells a file that a call named from one that the kernel opened by
// itself: for the reader of a fanotify event, below another open, for a core dump, for a
// driver.
func TestTraceOpenAsked(t *testing.T) {
	out := runNativeC(t, "trace_open_asked", runningCallHarness(t)+`
int main(void) {
  static struct nameidata first, below = { &first };
  static const struct { const char *name; struct nameidata *walk; __u32 flags; unsigned long nr; long ax; int asked; __u32 open; } cases[] = {
    { "open", &first, 0, 2, -38, 1 }, { "openat", &first, 0, 257, -38, 1 }, { "openat2", &first, 0, 437, -38, 1 },
    { "openat of an x32 program", &first, 0, 257 | TRACE_X32_SYSCALL_BIT, -38, 1 },
    { "32-bit open", &first, 0, 5, -38, 1 }, { "32-bit openat", &first, 0, 295, -38, 1 },
    { "open_by_handle_at", &first, 0, 304, -38, 1 }, { "32-bit open_by_handle_at", &first, 0, 342, -38, 1 },
    { "acct", &first, 0, 163, -38, 1 }, { "swapon", &first, 0, 167, -38, 1 }, { "swapoff", &first, 0, 168, -38, 1 },
    { "32-bit swapoff", &first, 0, 115, -38, 1 },
    { "io_uring in io_uring_enter", &first, 0, 426, -38, 1, 0x800 }, { "io_uring in io_uring_register", &first, 0, 427, -38, 1, 0x800 },
    { "io_uring in an exec", &first, 0, 59, -38, 1, 0x800 }, { "io_uring in a traced call", &first, 0, 110, -38, 1, 0x800 },
    { "io_uring after a read", &first, 0, 0, 5, 1, 0x800 },
    { "worker of io_uring", &first, 0, 0, 0, 1 },
    { "read of a fanotify event", 0, 0, 0, -38, 0 }, { "read of one through io_uring", 0, 0, 426, -38, 0 },
    { "path of the kernel in an ioctl", &first, 0, 16, -38, 0 }, { "path below an open", &below, 0, 257, -38, 0 },
    { "path of the kernel in io_uring_enter", &first, 0, 426, -38, 0 }, { "path of the kernel in a mount", &first, 0, 165, -38, 0, 0x8000 /* O_LARGEFILE */ },
    { "path of the kernel in an exec", &first, 0, 59, -38, 0 }, { "path of the kernel in finit_module", &first, 0, 313, -38, 0 },
    { "core dump", &first, 0x400, 0, 5, 0 },
  };
  for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
    *saved = (struct pt_regs){ .ax = cases[i].ax, .orig_ax = cases[i].nr, .cs = 0x33 };
    task.nameidata = cases[i].walk;
    task.flags = cases[i].flags;
    if (trace_open_asked(cases[i].open) != cases[i].asked)
      printf("%s: asked %d\n", cases[i].name, !cases[i].asked);
  }
  return 0;
}
`)
	if out != "" {
		t.Error(out)
	}
}

// trace_addr_words keeps all of a destination that tells it from another, and has an IPv4
// address on an IPv6 socket as the IPv4 one.
func TestTraceAddrWords(t *testing.T) {
	out := runNativeC(t, "trace_addr_words", `typedef uint8_t __u8; typedef uint16_t __u16; typedef uint32_t __u32; typedef uint64_t __u64;
`+bpfSourceStruct(t, "wafio_trace.h", "trace_sockaddr_in6")+bpfSourceHelper(t, "wafio_trace.c", "trace_addr_words")+`
int main(void) {
  _Alignas(8) struct trace_sockaddr_in6 v6 = { .sin6_family = 10 }, mapped = v6, v4 = { .sin6_family = 2 };
  unsigned char *a = (unsigned char *)&v6, *m = (unsigned char *)&mapped, *b = (unsigned char *)&v4;
  __u64 whole[3], other[3];
  for (int i = 8; i < 24; i++) a[i] = i;
  trace_addr_words(whole, &v6);
  for (int i = 2; i < 24; i++) {
    if (i >= 4 && i < 8) continue; /* the flow label */
    a[i] ^= 0x80;
    trace_addr_words(other, &v6);
    a[i] ^= 0x80;
    if (!memcmp(whole, other, sizeof whole)) printf("byte %d of an IPv6 address is not told\n", i);
  }
  m[2] = b[2] = 53; m[18] = m[19] = 0xff;
  for (int i = 0; i < 4; i++) m[20 + i] = b[4 + i] = 10 + i;
  trace_addr_words(whole, &mapped);
  trace_addr_words(other, &v4);
  if (memcmp(whole, other, sizeof whole)) printf("a mapped address differs from the IPv4 one\n");
  return 0;
}
`)
	if out != "" {
		t.Error(out)
	}
}

// runningCallHarness is the C of the tests above: a thread with its saved registers.
func runningCallHarness(t *testing.T) string {
	return `typedef uint8_t __u8; typedef uint16_t __u16; typedef uint32_t __u32; typedef uint64_t __u64;
` + bpfSourceDefines(t, "wafio_trace.c", "TRACE_NR_", "TRACE_NO_", "TRACE_ENOSYS", "TRACE_O_NONBLOCK", "TRACE_X32_", "TRACE_PF_") + bpfSourceStruct(t, "wafio_trace.c", "trace_running") + `
struct pt_regs { unsigned long di, ax, orig_ax, cs; };
struct nameidata { struct nameidata *saved; };
struct task_struct { void *stack; struct nameidata *nameidata; __u32 flags; };
enum bpf_func_id { BPF_FUNC_task_pt_regs = 175 };
static _Alignas(16) char stack[16384];
static struct task_struct task = { stack };
static struct pt_regs *saved = (struct pt_regs *)(stack + sizeof stack - sizeof(struct pt_regs));
static int has_helper;
#define BPF_CORE_READ(p, field) ((p)->field)
#define bpf_core_enum_value_exists(type, value) has_helper
#define bpf_core_type_size(type) sizeof(type)
static __u64 bpf_get_current_task(void) { return (__u64)&task; }
static struct task_struct *bpf_get_current_task_btf(void) { return &task; }
static long bpf_task_pt_regs(struct task_struct *t) { return t == &task ? (long)saved : 0; }
` + bpfSourceHelper(t, "wafio_trace.c", "trace_running_call") +
		bpfSourceHelper(t, "wafio_trace.c", "trace_open_asked")
}
