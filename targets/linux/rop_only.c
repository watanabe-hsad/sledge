/* rop_only: no win function. A 512-byte read into a 64-byte stack buffer
 * gives RIP control; the only way forward is a ROP chain to execve("/bin/sh").
 * The gadget stubs and the "/bin/sh" string are part of the challenge image. */
typedef long i64;

static inline i64 sys3(i64 n, i64 a, i64 b, i64 c) {
    register i64 rax asm("rax") = n;
    register i64 rdi asm("rdi") = a;
    register i64 rsi asm("rsi") = b;
    register i64 rdx asm("rdx") = c;
    asm volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi), "r"(rdx)
                 : "rcx", "r11", "memory");
    return rax;
}

__asm__(
".text\n"
".global g_pop_rdi\n"
"g_pop_rdi: pop %rdi\n ret\n"
".global g_pop_rsi\n"
"g_pop_rsi: pop %rsi\n ret\n"
".global g_pop_rdx\n"
"g_pop_rdx: pop %rdx\n ret\n"
".global g_pop_rax\n"
"g_pop_rax: pop %rax\n ret\n"
".global g_syscall\n"
"g_syscall: syscall\n ret\n"
".section .rodata\n"
".global g_binsh\n"
"g_binsh: .asciz \"/bin/sh\"\n"
".section .data\n"
".global g_argv\n"
"g_argv: .quad g_binsh\n"
".quad 0\n"
".text\n");

extern const char g_binsh[];

__attribute__((noinline))
static void vuln(void) {
    char buf[64];
    sys3(0, 0, (i64)buf, 512);       /* no bounds check */
}

void _start(void) {
    vuln();
    sys3(60, 0, 0, 0);
    for (;;) {}
}
