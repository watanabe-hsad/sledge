/* CSAW 2018 Quals - "get_it" (pwn, 50 pts).
 * Reconstructed from the published binary: main() reads into a 32-byte stack
 * buffer with gets(), give_shell() runs system("/bin/sh").
 * Original binary is dynamically linked; this tree links the unchanged source
 * against runtime.c (syscall-only) so a static, libc-free port exists. */
#include <stdio.h>

void give_shell(void) {
    system("/bin/sh");
}

int main(void) {
    char buffer[32];
    puts("Do you understand gets?");
    gets(buffer);
    return 0;
}
