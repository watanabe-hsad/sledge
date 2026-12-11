/* Minimal freestanding runtime: _start + the three libc entry points used by
 * the challenge source. Only Linux syscalls, no libc. */
typedef long i64;
typedef unsigned long u64;
static inline i64 sys3(i64 n, i64 a, i64 b, i64 c) {
    register i64 rax asm("rax") = n;
    register i64 rdi asm("rdi") = a;
    register i64 rsi asm("rsi") = b;
    register i64 rdx asm("rdx") = c;
    asm volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi), "r"(rdx)
                 : "rcx", "r11", "memory");
    return rax;
}
static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }
char *gets(char *buf) {
    char c;
    u64 i = 0;
    for (;;) {
        i64 n = sys3(0, 0, (i64)&c, 1);
        if (n <= 0 || c == '\n') break;
        buf[i++] = c;                      /* deliberately unbounded */
    }
    buf[i] = 0;
    return buf;
}
int puts(const char *s) {
    sys3(1, 1, (i64)s, (i64)slen(s));
    sys3(1, 1, (i64)"\n", 1);
    return 0;
}
int system(const char *cmd) {
    char *argv[2];
    argv[0] = (char *)cmd;
    argv[1] = 0;
    sys3(59, (i64)cmd, (i64)argv, 0);      /* execve */
    return -1;
}
extern int main(void);
__attribute__((noreturn)) void _start(void) {
    main();
    sys3(60, 0, 0, 0);
    for (;;) {}
}
