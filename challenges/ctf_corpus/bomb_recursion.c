/* CMU Binary Bomb Lab Phase 4-inspired recursive binary-search crackme.
 * Exercises symbolic recursion depth and multi-variable bit-vector constraints. */
#include "syscall.h"

static const char flag[] = "FLAG{bomb_phase4_defused}\n";

__attribute__((noinline))
void win(void) {
    sys3(SYS_write, 1, (i64)flag, sizeof(flag) - 1);
    sys3(SYS_exit, 0, 0, 0);
    for (;;) {}
}

__attribute__((noinline))
static int func4(int target, int lo, int hi) {
    int mid = lo + ((hi - lo) >> 1);
    if (mid > target) {
        return 2 * func4(target, lo, mid - 1);
    } else if (mid < target) {
        return 2 * func4(target, mid + 1, hi) + 1;
    }
    return 0;
}

void _start(void) {
    u8 in[8];
    sys3(SYS_read, 0, (i64)in, 8);
    int a = (int)(in[0] & 0x0F);
    u32 b = (u32)in[1] | ((u32)in[2] << 8);
    if (a <= 14 && func4(a, 0, 14) == 5) {
        if (((b ^ 0x1337u) + (u32)(a * 17)) == 0x4242u) {
            win();
        }
    }
    sys3(SYS_exit, 1, 0, 0);
    for (;;) {}
}
