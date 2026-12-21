/* Native Linux RISC-V 64 (RV64IM) crackme with the exact same 32-bit hash as
 * targets/license.c (x86-64) and targets/arm64/license_arm64.c (ARM64). */
typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

static inline i64 sys3(i64 n, i64 a, i64 b, i64 c) {
    register i64 a0 asm("a0") = a;
    register i64 a1 asm("a1") = b;
    register i64 a2 asm("a2") = c;
    register i64 a7 asm("a7") = n;
    asm volatile("ecall" : "+r"(a0) : "r"(a1), "r"(a2), "r"(a7) : "memory");
    return a0;
}

static const char flag[] = "FLAG{rv64_cracked}\n";

__attribute__((noinline))
void win(void) {
    sys3(64, 1, (i64)flag, sizeof(flag) - 1);
    sys3(93, 0, 0, 0);
    for (;;) {}
}

void _start(void) {
    unsigned char in[64];
    sys3(63, 0, (i64)in, 64);
    u32 x = (u32)in[0] | ((u32)in[1] << 8) | ((u32)in[2] << 16) | ((u32)in[3] << 24);
    u32 h = (x ^ 0xdeadbeefu) * 0x01000193u;
    h ^= 0x5a5a5a5au;
    if (h == 0x12345678u) {
        win();
    }
    sys3(93, 1, 0, 0);
    for (;;) {}
}
