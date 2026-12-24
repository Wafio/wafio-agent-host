package ebpf

import "testing"

// trace_running_call tells a call of a program, 64-bit or 32-bit, from a kernel thread and
// from what runs after the call, on kernels with the helper for the saved registers and on
// those without.
func TestTraceRunningCall(t *testing.T) {
	src := `typedef uint8_t __u8; typedef uint16_t __u16; typedef uint32_t __u32; typedef uint64_t __u64;
` + bpfSourceDefines(t, "wafio_trace.c", "TRACE_NR_", "TRACE_NO_", "TRACE_ENOSYS") + bpfSourceStruct(t, "wafio_trace.c", "trace_running") + `
struct pt_regs { unsigned long di, ax, orig_ax, cs; };
struct task_struct { void *stack; };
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
` + bpfSourceHelper(t, "wafio_trace.c", "trace_running_call") + `
int main(void) {
  static const struct { const char *name; unsigned long cs, nr; long ax; int runs; __u64 call; __u32 fd; } cases[] = {
    { "64-bit sendmsg", 0x33, TRACE_NR_SENDMSG, -38, 1, TRACE_NR_SENDMSG, 5 },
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
`
	if out := runNativeC(t, "trace_running_call", src); out != "" {
		t.Error(out)
	}
}
