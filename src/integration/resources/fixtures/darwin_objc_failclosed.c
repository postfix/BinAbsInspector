/*
 * Fixture: darwin_objc_failclosed.c (CUJ 3d)
 * Thin arm64 Mach-O executable linked with -Wl,-undefined,dynamic_lookup.
 * Calls dynamic-lookup _objc_msgSend before writing to a local buffer so
 * ConservativeUnknownCallModel clobbers writable state and marks MODELS = UNSATISFIED (exit 4).
 */

#include <stddef.h>

extern void *objc_msgSend(void *self, void *op, ...);

int main(int argc, char **argv) {
    char out_buf[32];
    out_buf[0] = 'A';

    void *sel = (void *)"description";
    void *result = objc_msgSend((void *)argv, sel, argc);

    out_buf[1] = (result != NULL) ? '1' : '0';
    volatile char sink = out_buf[1];
    (void)sink;
    return (int)(unsigned char)out_buf[0];
}
