/* mul_overflow: the bound check is on n, the copy length is n*4. */
typedef long i64;
typedef unsigned u32;

static inline i64 sys3(i64 n, i64 a, i64 b, i64 c) {
    register i64 rax asm("rax") = n;
    register i64 rdi asm("rdi") = a;
    register i64 rsi asm("rsi") = b;
    register i64 rdx asm("rdx") = c;
    asm volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi), "r"(rdx)
                 : "rcx", "r11", "memory");
    return rax;
}
static const char flag[] = "FLAG{mul_overflow}\n";
__attribute__((noinline)) void win(void) {
    sys3(1, 1, (i64)flag, sizeof(flag) - 1);
    sys3(60, 0, 0, 0);
    for (;;) {}
}
static unsigned char src[256];

__attribute__((noinline))
static void copy(char *dst, const char *s, u32 n) {
    u32 i;
    for (i = 0; i < n; i++) dst[i] = s[i];
}

__attribute__((noinline))
static void vuln(void) {
    unsigned char in[8];
    char buf[64];
    u32 n;
    sys3(0, 0, (i64)in, 8);
    sys3(0, 0, (i64)src, 256);
    n = in[0];
    if (n < 64) {
        copy(buf, (const char *)src, n * 4);   /* 4*n bytes into 64 */
    }
}

void _start(void) {
    vuln();
    sys3(60, 0, 0, 0);
    for (;;) {}
}
