/* Real glibc-linked PIE binary compiled with -fstack-protector-strong.
 * Guarded by a 32-bit magic header; triggers real fs:0x28 stack canary failure. */
#include <stdint.h>
#include <string.h>
#include <unistd.h>

__attribute__((noinline))
static void vulnerable(const unsigned char *in, size_t n) {
    char local[16];
    memcpy(local, in, n);
    asm volatile("" :: "r"(local) : "memory");
}

int main(void) {
    unsigned char hdr[4];
    unsigned char body[48];
    memset(hdr, 0, sizeof(hdr));
    memset(body, 0, sizeof(body));
    if (read(0, hdr, 4) < 4) return 0;
    uint32_t magic;
    memcpy(&magic, hdr, 4);
    if (magic == 0x43414e52u) {
        ssize_t got = read(0, body, sizeof(body));
        if (got >= 32) {
            vulnerable(body, 40);
        }
    }
    return 0;
}
