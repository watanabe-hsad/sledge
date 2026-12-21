/* Real-world style binary TLV network frame parser (-O2 target).
 *
 * Frame layout:
 *   [0..1] magic   = "SL" (0x53, 0x4C)
 *   [2]    version = 1
 *   [3]    tag     = 0x07 (DATA)
 *   [4..5] length  = big-endian uint16 payload length
 *   [6..]  payload = `length` bytes
 *
 * Vulnerability (CWE-787 / CWE-125):
 *   Caller allocates a 16-byte `out` buffer, but `parse_tlv_frame` validates
 *   `plen <= 24` instead of `plen <= 16` before copying into `out`, causing a
 *   verified heap out-of-bounds write when 17 <= plen <= 24.
 *
 * Analyzed directly via under-constrained function-level symbolic execution:
 *   sledge run <bin> --func parse_tlv_frame --nargs 2 --buf-args 0,1 --buf-size 16 --goal bug
 */

#include <stdint.h>

__attribute__((noinline))
int parse_tlv_frame(const uint8_t *pkt, uint8_t *out) {
    if (pkt[0] != 0x53 || pkt[1] != 0x4C) {
        return -1;
    }
    if (pkt[2] != 1) {
        return -2;
    }
    if (pkt[3] != 0x07) {
        return -3;
    }
    uint16_t plen = ((uint16_t)pkt[4] << 8) | (uint16_t)pkt[5];
    if (plen == 0 || plen > 24) {
        return -4;
    }
    /* Bug: `out` is only 16 bytes, but plen can be up to 24 */
    uint8_t checksum = 0;
    for (uint16_t i = 0; i < plen; i++) {
        uint8_t b = pkt[6 + i];
        out[i] = b ^ 0xA5;
        checksum ^= b;
    }
    return (int)checksum;
}

__attribute__((noinline))
uint32_t tlv_checksum32(const uint8_t *buf, uint32_t n) {
    uint32_t acc = 0x13579BDFu;
    if (n > 8) n = 8;
    for (uint32_t i = 0; i < n; i++) {
        acc = (acc ^ (uint32_t)buf[i]) * 16777619u;
    }
    return acc;
}

#ifdef STANDALONE_MAIN
int main(void) {
    uint8_t pkt[32] = {0x53, 0x4C, 1, 0x07, 0, 4, 1, 2, 3, 4};
    uint8_t out[16] = {0};
    return parse_tlv_frame(pkt, out) >= 0 ? 0 : 1;
}
#else
void _start(void) {
    volatile int r = parse_tlv_frame((const uint8_t *)0, (uint8_t *)0);
    (void)r;
    for (;;) {}
}
#endif
