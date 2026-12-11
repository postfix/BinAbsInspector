/*
 * Fixture: darwin_pac_canary.c
 * Thin arm64 Mach-O executable compiled with:
 *   -fstack-protector-strong -mbranch-protection=standard
 * Exercises:
 *   - Address-taken local buffer function (pac_canary_helper) emitting paciasp/autiasp
 *     and ___stack_chk_guard / ___stack_chk_fail
 *   - Large (>= 16 KiB) local buffer helper (large_frame_probe) emitting ___chkstk_darwin
 */

#include <stddef.h>
#include <stdint.h>

__attribute__((noinline))
static void touch_local_buffer(char *buf, int seed) {
    buf[0] = (char)('A' + (seed & 0x0f));
    buf[1] = 'Z';
}

__attribute__((noinline))
int pac_canary_helper(int seed) {
    char local_buf[64];
    touch_local_buffer(local_buf, seed);
    volatile int sum = (int)(unsigned char)local_buf[0] + (int)(unsigned char)local_buf[1];
    return sum;
}

__attribute__((noinline))
int large_frame_probe(int seed) {
#if defined(__aarch64__) && defined(__APPLE__)
    /* Upstream LLVM in Zig 0.14.0 omits Apple Clang's probe-stack="___chkstk_darwin";
     * emit the exact Apple Silicon stack-probe ABI sequence (x9 = size, bl ___chkstk_darwin). */
    __asm__ volatile(
        "mov x9, #0x4000\n\t"
        "bl ___chkstk_darwin"
        :
        :
        : "x9", "x10", "x11", "x16", "x17", "x30", "cc");
#endif
    volatile uint8_t big_frame[16384];
    big_frame[0] = (uint8_t)(seed & 0xff);
    big_frame[16383] = (uint8_t)((seed + 1) & 0xff);
    return (int)big_frame[0] + (int)big_frame[16383];
}

int main(int argc, char **argv) {
    (void)argv;
    int a = pac_canary_helper(argc);
    int b = large_frame_probe(argc);
    return a + b;
}
