/*
 * Fixture: darwin_dylib.c (CUJ 2)
 * Thin arm64 Mach-O dynamic library (MH_DYLIB), compiled with:
 *   -dynamiclib -O1 -D_FORTIFY_SOURCE=2 -fstack-protector-strong -mbranch-protection=standard
 * Exercises:
 *   - Exported non-static global read via __got (g_dylib_exported_magic)
 *   - Initialized __DATA_CONST pointer table (g_dylib_handler_table)
 *   - Address-taken local struct with fixed-offset scalar accesses triggering stack canary + PAC
 *   - ___memcpy_chk heap buffer overflow (CWE-787) and use-after-free write (CWE-416)
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(__has_builtin)
#if __has_builtin(__builtin___memcpy_chk)
#define BAI_MEMCPY_CHK(dst, src, len, dstlen) __builtin___memcpy_chk((dst), (src), (len), (dstlen))
#endif
#endif
#ifndef BAI_MEMCPY_CHK
extern void *__memcpy_chk(void *dst, const void *src, size_t len, size_t dstlen);
#define BAI_MEMCPY_CHK(dst, src, len, dstlen) __memcpy_chk((dst), (src), (len), (dstlen))
#endif

typedef int (*dylib_handler_fn)(int);

struct packet_ctx {
    uint64_t tag;
    uint64_t flags;
};

/* Exported non-static writable global accessed via __got on arm64 Darwin. */
uint64_t g_dylib_exported_magic = 0x42414931504B5432ULL;

/* Read-only 24-byte payload in __TEXT,__const (safe to read in GENERIC mode). */
static const uint8_t PACKET_SRC_BYTES[24] = {
    0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50,
    0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58
};

__attribute__((noinline))
static int handler_alpha(int v) {
    return v + 11;
}

__attribute__((noinline))
static int handler_beta(int v) {
    return v + 29;
}

/* Initialized constant pointer table placed in __DATA_CONST for Q4 probing. */
const dylib_handler_fn g_dylib_handler_table[2] = {
    handler_alpha,
    handler_beta
};

__attribute__((noinline))
static void init_packet_ctx(struct packet_ctx *ctx, uint64_t magic) {
    ctx->tag = magic;
    ctx->flags = 0x1001ULL;
}

__attribute__((noinline))
int dylib_safe_control(int x) {
    char *ok_buf = (char *)malloc(32);
    if (ok_buf == NULL) {
        return -1;
    }
    BAI_MEMCPY_CHK(ok_buf, PACKET_SRC_BYTES, 16, 32);
    volatile char read_back = ((volatile char *)ok_buf)[0];
    int res = x + (int)(unsigned char)read_back;
    free(ok_buf);
    return res;
}

__attribute__((noinline))
int parse_packet(const uint8_t *buf, size_t len) {
    if (buf == NULL && len == 0) {
        return -1;
    }

    /* Read exported non-static global via __got without relying on its concrete value. */
    volatile uint64_t got_magic = g_dylib_exported_magic;

    /* Address-taken local struct with fixed scalar offsets triggers stack canary + PAC. */
    struct packet_ctx ctx;
    init_packet_ctx(&ctx, 0x44594C4942ULL);
    volatile uint64_t ctx_acc = ctx.tag + ctx.flags + (got_magic & 0ULL);

    char *heap_buf = (char *)malloc(16);
    if (heap_buf == NULL) {
        return -1;
    }

    /* CWE-787: 24-byte fortified copy into 16-byte heap buffer via ___memcpy_chk. */
    BAI_MEMCPY_CHK(heap_buf, PACKET_SRC_BYTES, sizeof(PACKET_SRC_BYTES), 16);
    volatile char first_byte = ((volatile char *)heap_buf)[0];

    free(heap_buf);

    /* CWE-416: use-after-free write prevented from -O1 dead-store elimination. */
    volatile char *uaf_ptr = heap_buf;
    uaf_ptr[0] = 'Z';

    return (int)(unsigned char)first_byte + (int)(ctx_acc & 0x7FFFFFFFULL);
}
