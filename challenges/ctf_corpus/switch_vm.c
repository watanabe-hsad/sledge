/* Classic CTF Bytecode VM crackme: tiny 7-opcode register VM validating a 4-byte key.
 * Exercises symbolic execution through an interpreter fetch-decode-dispatch loop. */
#include "syscall.h"

static const char flag[] = "FLAG{vm_bytecode_owned}\n";

__attribute__((noinline))
void win(void) {
    sys3(SYS_write, 1, (i64)flag, sizeof(flag) - 1);
    sys3(SYS_exit, 0, 0, 0);
    for (;;) {}
}

enum { OP_LOAD_IN = 1, OP_ADD = 2, OP_XOR = 3, OP_MUL = 4, OP_SUB = 5, OP_CHECK = 6, OP_HALT = 7 };

void _start(void) {
    u8 in[8];
    sys3(SYS_read, 0, (i64)in, 8);
    /* Embedded VM bytecode program:
     *   acc = in[0]; acc ^= 0x5A; acc = (acc + in[1]) * 3;
     *   acc ^= (in[2] + 0x11); acc -= in[3]; CHECK(acc == 0x1337)
     * Plus individual byte constraints so solution is unique! */
    static const u32 prog[] = {
        OP_LOAD_IN, 0,
        OP_XOR,     0x5A,
        OP_ADD,     0x13,
        OP_CHECK,   0x28,        /* (in[0] ^ 0x5A) + 0x13 == 0x28 -> in[0] = 0x4F ('O') */
        OP_LOAD_IN, 1,
        OP_MUL,     7,
        OP_XOR,     0x33,
        OP_CHECK,   0x23e,       /* (in[1] * 7) ^ 0x33 == 0x23e -> in[1] = 0x4B ('K') */
        OP_LOAD_IN, 2,
        OP_ADD,     0x40,
        OP_SUB,     0x12,
        OP_CHECK,   0x61,        /* in[2] + 0x2E == 0x61 -> in[2] = 0x33 ('3') */
        OP_LOAD_IN, 3,
        OP_XOR,     0xAA,
        OP_CHECK,   0x9A,        /* in[3] ^ 0xAA == 0x9A -> in[3] = 0x30 ('0') */
        OP_HALT,    0,
    };
    u32 acc = 0;
    int ok = 1;
    for (int pc = 0; ; pc += 2) {
        u32 op = prog[pc];
        u32 arg = prog[pc + 1];
        if (op == OP_LOAD_IN) acc = in[arg];
        else if (op == OP_ADD) acc += arg;
        else if (op == OP_XOR) acc ^= arg;
        else if (op == OP_MUL) acc *= arg;
        else if (op == OP_SUB) acc -= arg;
        else if (op == OP_CHECK) { if (acc != arg) ok = 0; }
        else break;
    }
    if (ok) {
        win();
    }
    sys3(SYS_exit, 1, 0, 0);
    for (;;) {}
}
