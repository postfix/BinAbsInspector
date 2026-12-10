/*
 * Fixture: local_overlap_mem.c
 * Exercises N02/N03 byte-interval overlap (word/halfword/byte union and
 * memcpy/memset) and S04 DATA_MEMORY_KNOWN vs DATA_MEMORY_MAY dependencies.
 */

#include <stdint.h>
#include <string.h>

typedef union {
    uint32_t word;
    uint16_t half[2];
    uint8_t bytes[4];
} overlap_word_t;

__attribute__((noinline))
uint32_t known_overlap_ops(void) {
    overlap_word_t u;
    memset(&u, 0, sizeof(u));
    u.word = 0x11223344u;
    u.bytes[1] = 0xAAu;
    u.half[1] = 0xBBCCu;
    uint32_t read_back = u.word;

    uint8_t src[8];
    uint8_t dst[8];
    memset(src, 0x12, sizeof(src));
    memcpy(dst, src, sizeof(dst));
    uint32_t copied_word = 0;
    memcpy(&copied_word, dst + 2, sizeof(copied_word));

    uint32_t combined = read_back ^ copied_word;
    volatile uint32_t sink = combined;
    (void)sink;
    return combined;
}

__attribute__((noinline))
uint32_t may_alias_ops(int selector) {
    uint8_t buf[8];
    memset(buf, 0x01, sizeof(buf));

    /* Two-target pointer write yields DATA_MEMORY_MAY overlap on buf[0..4). */
    uint8_t *target = (selector > 1) ? &buf[0] : &buf[4];
    *target = 0x7Fu;

    uint32_t low = 0;
    memcpy(&low, &buf[0], sizeof(low));
    volatile uint32_t sink = low;
    (void)sink;
    return low;
}

int main(int argc, char **argv) {
    (void)argv;

    uint32_t a = known_overlap_ops();
    uint32_t b = may_alias_ops(argc);
    uint32_t res = a + b;
    volatile uint32_t main_sink = res;
    (void)main_sink;
    return (int)(res & 0x7FFFFFFFu);
}
