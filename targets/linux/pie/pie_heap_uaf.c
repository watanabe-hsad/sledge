/* Real glibc-linked PIE binary: multi-stage guarded heap use-after-free. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    unsigned char buf[16];
    memset(buf, 0, sizeof(buf));
    if (read(0, buf, sizeof(buf)) < 6) {
        return 0;
    }
    volatile char *p = (volatile char *)malloc(32);
    if (!p) return 1;
    uint32_t key;
    memcpy(&key, buf + 1, 4);
    if (buf[0] == 'U' && key == 0xdeadbeefu) {
        free((void *)p);
        p[0] = (char)buf[5];             /* heap-use-after-free write */
    } else {
        free((void *)p);
    }
    return 0;
}
