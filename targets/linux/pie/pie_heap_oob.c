/* Real glibc-linked PIE binary: guarded heap-buffer-overflow.
 * Sledge analyzes the uninstrumented PIE binary via ShadowHeap + HybridEngine;
 * CI verifies the discovered input against a real -fsanitize=address build. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    unsigned char buf[32];
    memset(buf, 0, sizeof(buf));
    if (read(0, buf, sizeof(buf)) < 8) {
        return 0;
    }
    uint32_t magic;
    memcpy(&magic, buf, 4);
    if (magic == 0x534c4447u) {          /* "GDLS" / little-endian magic */
        char *p = (char *)malloc(16);
        if (!p) return 1;
        memcpy(p, buf + 4, 24);          /* 24-byte write into 16-byte chunk */
        free(p);
    }
    return 0;
}
