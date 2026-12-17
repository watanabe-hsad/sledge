typedef unsigned long u64;
typedef long i64;

static inline i64 sys3(i64 n, i64 a, i64 b, i64 c) {
    register i64 x0 asm("x0") = a;
    register i64 x1 asm("x1") = b;
    register i64 x2 asm("x2") = c;
    register i64 x16 asm("x16") = n;
    asm volatile("svc #0x80" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x16) : "memory");
    return x0;
}
#define SYS_exit  1
#define SYS_read  3
#define SYS_write 4

static const char flag[] = "FLAG{arm64_owned}\n";

__attribute__((noinline))
void win(void) {
    sys3(SYS_write, 1, (i64)flag, sizeof(flag) - 1);
    sys3(SYS_exit, 0, 0, 0);
    for (;;) {}
}

__attribute__((noinline))
static void copy(char *dst, const char *src, unsigned n) {
    unsigned i;
    for (i = 0; i < n; i++) {
        dst[i] = src[i];
    }
}

__attribute__((noinline))
static void vuln(void) {
    char buf[16];
    char in[64];
    unsigned n;
    sys3(SYS_read, 0, (i64)in, 64);
    n = (unsigned)(in[0] & 63);
    copy(buf, in + 1, n);
    asm volatile("" :: "r"(buf) : "memory");
}

void _start(void) {
    vuln();
    sys3(SYS_exit, 0, 0, 0);
    for (;;) {}
}
