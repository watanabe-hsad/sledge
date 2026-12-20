/* Real glibc-linked PIE binary: CWE-190 16-bit integer wrap -> CWE-122 heap overflow.
 * alloc_sz = (uint16_t)(n + 16) wraps to a tiny allocation when n >= 0xFFF0,
 * while memcpy writes 24 bytes into the undersized chunk. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    unsigned char buf[32];
    memset(buf, 0, sizeof(buf));
    if (read(0, buf, sizeof(buf)) < 4) {
        return 0;
    }
    uint16_t n;
    memcpy(&n, buf, 2);
    if (n >= 0xFFF4u) {
        uint16_t alloc_sz = (uint16_t)(n + 16u);   /* wraps to 4..15 bytes! */
        char *p = (char *)malloc(alloc_sz);
        if (!p) return 1;
        memcpy(p, buf + 2, 24);                    /* overflows undersized heap chunk */
        free(p);
    }
    return 0;
}
