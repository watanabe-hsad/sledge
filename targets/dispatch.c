/* dispatch.c -- overflow a struct's inline buffer into the function pointer
 * that immediately follows it, then call through the corrupted pointer.
 *
 *   struct obj { char data[32]; void (*handler)(void); };
 *   copy(o.data, input + 1, n);   // n is attacker-controlled, no bound check
 *   o.handler();
 */
typedef unsigned long u64;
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
#define SYS_write 0x2000004
#define SYS_read  0x2000003
#define SYS_exit  0x2000001

static const char flag[] = "FLAG{x64_dispatch}\n";

__attribute__((noinline))
void win(void) {
    sys3(SYS_write, 1, (i64)flag, sizeof(flag) - 1);
    sys3(SYS_exit, 0, 0, 0);
    for (;;) {}
}

__attribute__((noinline))
static void deny(void) {
    sys3(SYS_exit, 1, 0, 0);
    for (;;) {}
}

struct obj {
    char data[32];
    void (*handler)(void);
};

static struct obj o = {{0}, deny};

__attribute__((noinline))
static void copy(char *dst, const char *src, unsigned n) {
    unsigned i;
    for (i = 0; i < n; i++) {
        dst[i] = src[i];
    }
}

void _start(void) {
    unsigned char in[64];
    unsigned n;
    sys3(SYS_read, 0, (i64)in, 64);
    n = (unsigned)(in[0] & 63);
    copy(o.data, (const char *)in + 1, n);
    o.handler();
    sys3(SYS_exit, 0, 0, 0);
    for (;;) {}
}
