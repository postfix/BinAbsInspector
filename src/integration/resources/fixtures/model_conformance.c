/*
 * Fixture: model_conformance.c
 * Exercises core C standard library models (malloc, free, memcpy, memset,
 * memmove, strlen, strcpy, strncpy, strdup, atoi) across normal, allocation-
 * failure, partial-copy, and uncertain-size paths.
 */

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline))
int exercise_core_models(int guard) {
    int accum = 0;

    char *buf = (char *)malloc(32);
    if (buf == NULL) {
        return -1;
    }

    memset(buf, 0x41, 32);

    /* Raw byte-span copy including an embedded NUL byte. */
    const char raw_bytes[4] = {'A', '\0', 'B', 'C'};
    memcpy(buf, raw_bytes, sizeof(raw_bytes));

    /* Overlapping forward move within the same heap buffer. */
    memmove(buf + 2, buf, 4);
    accum += (unsigned char)buf[3];

    char str_a[32];
    strcpy(str_a, "conformance");
    size_t len_a = strlen(str_a);
    accum += (int)len_a;

    /* Partial copy path: bounded strncpy with explicit NUL termination. */
    char str_b[16];
    strncpy(str_b, "partial_truncate", 7);
    str_b[7] = '\0';
    size_t len_b = strlen(str_b);
    accum += (int)len_b;

    char *dup = strdup(str_a);
    if (dup != NULL) {
        accum += (int)strlen(dup);
        free(dup);
    }

    int num_ok = atoi("42");
    int num_fallback = atoi("non_numeric");
    accum += num_ok + num_fallback;

    free(buf);

    /* Defined C no-op free(NULL). */
    char *null_ptr = NULL;
    free(null_ptr);

    /* Uncertain-size allocation, initialization, and copy path. */
    if (guard > 1) {
        size_t dyn_sz = (guard > 2) ? 16u : 24u;
        char *dyn_buf = (char *)malloc(dyn_sz);
        if (dyn_buf != NULL) {
            memset(dyn_buf, 0x2A, dyn_sz);
            char stack_tmp[32];
            memcpy(stack_tmp, dyn_buf, dyn_sz);
            volatile char first_byte = stack_tmp[0];
            accum += (int)(unsigned char)first_byte;
            free(dyn_buf);
        }
    }

    volatile int sink = accum;
    (void)sink;
    return accum;
}

int main(int argc, char **argv) {
    (void)argv;

    volatile int guard = argc;
    int res = exercise_core_models(guard);
    volatile int main_sink = res;
    (void)main_sink;
    return res;
}
