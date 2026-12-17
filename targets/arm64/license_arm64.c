typedef unsigned long u64;
typedef long i64;
typedef unsigned u32;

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

static const char flag[] = "FLAG{arm64_cracked}\n";

__attribute__((noinline))
static void win(void) {
    sys3(SYS_write, 1, (i64)flag, sizeof(flag) - 1);
    sys3(SYS_exit, 0, 0, 0);
    for (;;) {}
}

void _start(void) {
    unsigned char in[64];
    sys3(SYS_read, 0, (i64)in, 64);
    u32 x = (u32)in[0] | ((u32)in[1] << 8) | ((u32)in[2] << 16) | ((u32)in[3] << 24);
    u32 h = (x ^ 0xdeadbeefu) * 0x01000193u;
    h ^= 0x5a5a5a5au;
    if (h == 0x12345678u) {
        win();
    }
    sys3(SYS_exit, 1, 0, 0);
    for (;;) {}
}
