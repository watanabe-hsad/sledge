/* Real glibc-linked PIE binary: guarded heap double-free. */
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    unsigned char buf[8];
    memset(buf, 0, sizeof(buf));
    if (read(0, buf, sizeof(buf)) < 2) {
        return 0;
    }
    char *p = (char *)malloc(24);
    if (!p) return 1;
    free(p);
    if (buf[0] == 'D' && buf[1] == 'F') {
        free(p);                         /* double-free */
    }
    return 0;
}
