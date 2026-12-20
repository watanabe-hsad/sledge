/* Classic CTF 4-round Add-Rotate-XOR (ARX) Feistel-like cipher crackme.
 * Exercises CDCL bit-blasting of multi-round rol/ror + 32-bit modular addition. */
#include "syscall.h"

static const char flag[] = "FLAG{arx_4rounds_broken}\n";

__attribute__((noinline))
void win(void) {
    sys3(SYS_write, 1, (i64)flag, sizeof(flag) - 1);
    sys3(SYS_exit, 0, 0, 0);
    for (;;) {}
}

static inline u32 rotl32(u32 v, u32 n) { return (v << n) | (v >> (32 - n)); }
static inline u32 rotr32(u32 v, u32 n) { return (v >> n) | (v << (32 - n)); }

void _start(void) {
    u8 in[8];
    sys3(SYS_read, 0, (i64)in, 8);
    u32 l = (u32)in[0] | ((u32)in[1] << 8) | ((u32)in[2] << 16) | ((u32)in[3] << 24);
    u32 r = (u32)in[4] | ((u32)in[5] << 8) | ((u32)in[6] << 16) | ((u32)in[7] << 24);
    static const u32 keys[4] = {0x9e3779b9u, 0x7f4a7c15u, 0xf39cc060u, 0x243f6a88u};

    for (int i = 0; i < 4; i++) {
        l = rotl32(l + r, 7) ^ keys[i];
        r = rotr32(r ^ l, 5) + keys[i];
    }
    /* Known ciphertext for plaintext ("SLED", "GE30") = (0x44454c53, 0x30334547) */
    if (l == 0x6d9e9c65u && r == 0x52a72b4au) {
        win();
    }
    sys3(SYS_exit, 1, 0, 0);
    for (;;) {}
}
