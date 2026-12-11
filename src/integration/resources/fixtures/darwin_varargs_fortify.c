/*
 * Fixture: darwin_varargs_fortify.c
 * Thin arm64 Mach-O executable compiled at both -O0 and -O1 -D_FORTIFY_SOURCE=2.
 * Exercises:
 *   - Darwin stack-passed variadics in sscanf and execl (CWE-78)
 *   - Tail call to __stubs (b _execl at -O1)
 *   - Tainted format string in snprintf / ___snprintf_chk (CWE-134)
 *   - sizeof(pointer) in strlcpy / ___strlcpy_chk (CWE-467)
 */

#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#if defined(_FORTIFY_SOURCE) && _FORTIFY_SOURCE > 0
extern int __snprintf_chk(char *s, size_t maxlen, int flag, size_t os, const char *fmt, ...);
extern size_t __strlcpy_chk(char *dst, const char *src, size_t len, size_t dstlen);
#define BAI_SNPRINTF_CALL(dst, maxlen, fmt) (__snprintf_chk)((dst), (maxlen), 2, sizeof(dst), (fmt))
#define BAI_STRLCPY_CALL(dst, src, len) (__strlcpy_chk)((dst), (src), (len), sizeof(dst))
#else
#define BAI_SNPRINTF_CALL(dst, maxlen, fmt) snprintf((dst), (maxlen), (fmt))
#define BAI_STRLCPY_CALL(dst, src, len) strlcpy((dst), (src), (len))
#endif

__attribute__((noinline))
int tail_exec_helper(const char *cmd) {
    /* Variadic stack arguments starting at SP+0 on Darwin arm64; tail-call at -O1. */
    return execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
}

__attribute__((noinline))
int run_varargs_and_fortify(int argc, const char *user_arg) {
    int parsed_a = 0;
    int parsed_b = 0;
    int matched = sscanf(user_arg, "%d:%d", &parsed_a, &parsed_b);

    char fmt_out[64];
    int fmt_rc = BAI_SNPRINTF_CALL(fmt_out, sizeof(fmt_out), user_arg);

    char copy_dst[16];
    const char *src_ptr = user_arg;
    /* CWE-467: sizeof(src_ptr) passes pointer size (8) instead of destination buffer size. */
    size_t copied = BAI_STRLCPY_CALL(copy_dst, src_ptr, sizeof(src_ptr));

    volatile int sink = matched + parsed_a + parsed_b + fmt_rc + (int)copied
            + (int)(unsigned char)fmt_out[0] + (int)(unsigned char)copy_dst[0];

    if (argc > 4) {
        return tail_exec_helper(user_arg);
    }
    return sink;
}

int main(int argc, char **argv) {
    if (argc > 1 && argv != NULL && argv[1] != NULL) {
        return run_varargs_and_fortify(argc, argv[1]);
    }
    return 0;
}
