/* CMU Binary Bomb Lab Phase 5-inspired substitution table cipher.
 * Maps 6 input bytes through table[in[i] & 0xF] and compares against "flyers".
 * Exercises bounded ITE symbolic memory (--sym-mem) on x86-64 and ARM64. */
#include "syscall.h"

static const char flag[] = "FLAG{bomb_phase5_defused}\n";
static const char table[16] = "maduiersnfotvbyl";
static const char want[6] = "flyers";

__attribute__((noinline))
void win(void) {
    sys3(SYS_write, 1, (i64)flag, sizeof(flag) - 1);
    sys3(SYS_exit, 0, 0, 0);
    for (;;) {}
}

void _start(void) {
    u8 in[8];
    sys3(SYS_read, 0, (i64)in, 8);
    int ok = 1;
    for (int i = 0; i < 6; i++) {
        u8 idx = in[i] & 0x0F;
        if (table[idx] != want[i]) {
            ok = 0;
        }
    }
    if (ok) {
        win();
    }
    sys3(SYS_exit, 1, 0, 0);
    for (;;) {}
}
