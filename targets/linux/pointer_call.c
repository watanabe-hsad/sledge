/* pointer_call: the call target is read from an attacker buffer at an
 * attacker-chosen offset. The load address is symbolic (payload + off), so a
 * concrete-address symbolic engine cannot execute it at all. */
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
static const char flag[] = "FLAG{symaddr}\n";
__attribute__((noinline)) void win(void) {
    sys3(1, 1, (i64)flag, sizeof(flag) - 1);
    sys3(60, 0, 0, 0);
    for (;;) {}
}
__attribute__((noinline)) void nope(void) {
    sys3(60, 1, 0, 0);
    for (;;) {}
}
void _start(void) {
    unsigned char choice[8];
    unsigned char payload[64];
    sys3(0, 0, (i64)choice, 8);
    sys3(0, 0, (i64)payload, 64);
    unsigned off = choice[0] & 63;
    void (*fn)(void) = *(void (**)(void))(payload + off);   /* symbolic address */
    fn();
    sys3(60, 0, 0, 0);
    for (;;) {}
}
