/* heap_overflow: two adjacent pool objects; a read past object A's data
 * overwrites object B's function pointer, then B is called. */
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
static const char flag[] = "FLAG{heap_overflow}\n";
__attribute__((noinline)) void win(void) {
    sys3(1, 1, (i64)flag, sizeof(flag) - 1);
    sys3(60, 0, 0, 0);
    for (;;) {}
}
__attribute__((noinline)) static void nope(void) {
    sys3(60, 1, 0, 0);
    for (;;) {}
}

struct obj { char data[32]; void (*fn)(void); };
static char pool[512];
static struct obj *a = (struct obj *)pool;
static struct obj *b = (struct obj *)(pool + 128);

void _start(void) {
    a->fn = nope;
    b->fn = nope;
    sys3(0, 0, (i64)a->data, 168);   /* b->fn lives at pool+160 */
    b->fn();
    sys3(60, 0, 0, 0);
    for (;;) {}
}
