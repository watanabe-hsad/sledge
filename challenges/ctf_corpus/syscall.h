/* Cross-architecture freestanding syscall shim (macOS x86-64 & ARM64). */
#ifndef SLEDGE_CTF_SYSCALL_H
#define SLEDGE_CTF_SYSCALL_H

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

#if defined(__aarch64__)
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
#else
static inline i64 sys3(i64 n, i64 a, i64 b, i64 c) {
    register i64 rax asm("rax") = n;
    register i64 rdi asm("rdi") = a;
    register i64 rsi asm("rsi") = b;
    register i64 rdx asm("rdx") = c;
    asm volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi), "r"(rdx)
                 : "rcx", "r11", "memory");
    return rax;
}
#define SYS_exit  0x2000001
#define SYS_read  0x2000003
#define SYS_write 0x2000004
#endif

#endif
