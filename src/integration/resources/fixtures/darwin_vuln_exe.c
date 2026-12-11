/*
 * Fixture: darwin_vuln_exe.c (CUJ 1)
 * Thin arm64 Mach-O executable (MH_EXECUTE) containing zero unmodeled calls.
 * Exercises:
 *   - Safe control path (bounded malloc/memcpy/strlcpy/snprintf/free)
 *   - Heap buffer overflow via memcpy and strlcpy on malloc(16) (CWE-787)
 *   - Format-string vulnerability via snprintf with tainted argv[1] (CWE-134)
 *   - Clean heap deallocation across all paths (no CWE-415 / CWE-416)
 */

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char LARGE_RO_PAYLOAD[36] = "0123456789abcdef0123456789abcdef012";
static const char SAFE_RO_LITERAL[12] = "safe_status";

__attribute__((noinline))
int safe_control_path(void) {
    char *safe_buf = (char *)malloc(64);
    if (safe_buf == NULL) {
        return -1;
    }
    memcpy(safe_buf, SAFE_RO_LITERAL, sizeof(SAFE_RO_LITERAL));
    strlcpy(safe_buf, SAFE_RO_LITERAL, 64);

    char *fmt_safe = (char *)malloc(64);
    if (fmt_safe == NULL) {
        free(safe_buf);
        return -1;
    }
    int n = snprintf(fmt_safe, 64, "status=%s", safe_buf);
    volatile int sink = (int)(unsigned char)fmt_safe[0] + n;
    (void)sink;

    free(fmt_safe);
    free(safe_buf);
    return 0;
}

int main(int argc, char **argv) {
    int rc = safe_control_path();

    /* CWE-787: malloc(16) overflowed by larger read-only global via memcpy + strlcpy. */
    char *oob_buf = (char *)malloc(16);
    if (oob_buf == NULL) {
        return 1;
    }
    memcpy(oob_buf, LARGE_RO_PAYLOAD, sizeof(LARGE_RO_PAYLOAD));
    volatile char c1 = oob_buf[0];

    char *oob_str_buf = (char *)malloc(16);
    if (oob_str_buf == NULL) {
        free(oob_buf);
        return 1;
    }
    strlcpy(oob_str_buf, LARGE_RO_PAYLOAD, 32);
    volatile char c2 = oob_str_buf[0];
    (void)c1;
    (void)c2;

    free(oob_str_buf);
    free(oob_buf);

    /* CWE-134: tainted argv[1] passed as format string to snprintf into heap buffer. */
    if (argc > 1 && argv != NULL && argv[1] != NULL) {
        char *fmt_buf = (char *)malloc(64);
        if (fmt_buf == NULL) {
            return 1;
        }
        int written = snprintf(fmt_buf, 64, argv[1]);
        volatile int fmt_sink = written + (int)(unsigned char)fmt_buf[0];
        (void)fmt_sink;
        free(fmt_buf);
    }

    return rc;
}
