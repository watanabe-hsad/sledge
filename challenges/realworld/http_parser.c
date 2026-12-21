/* Real-world style HTTP/1.x request-line parser (-O2 target).
 *
 * Parses `"GET <uri> HTTP/1.1\r\n"` using a character-scanning loop.
 * Demonstrates loop-bounded under-constrained symbolic execution (`--loop-bound`)
 * catching an off-by-one / missing bounds check when copying the URI into a
 * 16-byte destination buffer (CWE-787 heap out-of-bounds write).
 */

#include <stdint.h>

__attribute__((noinline))
int parse_http_request_line(const uint8_t *req, uint8_t *uri_out) {
    /* Require "GET /" prefix */
    if (req[0] != 'G' || req[1] != 'E' || req[2] != 'T' || req[3] != ' ' || req[4] != '/') {
        return -1;
    }
    /* Copy URI until space or CR/LF, missing cap against 16-byte uri_out */
    uint32_t i = 4;
    uint32_t j = 0;
    while (i < 32) {
        uint8_t c = req[i];
        if (c == ' ' || c == '\r' || c == '\n' || c == 0) {
            break;
        }
        uri_out[j++] = c;
        i++;
    }
    uri_out[j] = 0;
    return (int)j;
}

#ifdef STANDALONE_MAIN
int main(void) {
    const uint8_t req[32] = "GET /index.html HTTP/1.1\r\n";
    uint8_t out[16] = {0};
    return parse_http_request_line(req, out) > 0 ? 0 : 1;
}
#else
void _start(void) {
    volatile int r = parse_http_request_line((const uint8_t *)0, (uint8_t *)0);
    (void)r;
    for (;;) {}
}
#endif
