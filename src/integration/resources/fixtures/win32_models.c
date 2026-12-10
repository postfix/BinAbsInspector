/*
 * Fixture: win32_models.c
 * Windows PE64/PE32-only fixture exercising Win32/CRT *A models (HeapAlloc,
 * HeapFree, VirtualAlloc, VirtualFree, GlobalAlloc, GlobalFree, lstrcpyA,
 * lstrlenA, strcpy_s, memcpy_s, GetEnvironmentVariableA) and a >4096-byte
 * stack frame triggering __chkstk / ___chkstk_ms stack probing.
 */

#include <windows.h>
#include <string.h>

__attribute__((noinline))
int large_stack_probe(int seed) {
    volatile char large_frame[8192];
    large_frame[0] = (char)(seed & 0x7F);
    large_frame[4096] = (char)((seed + 1) & 0x7F);
    large_frame[8191] = (char)((seed + 2) & 0x7F);
    int sum = (int)large_frame[0] + (int)large_frame[4096] + (int)large_frame[8191];
    volatile int sink = sum;
    (void)sink;
    return sum;
}

__attribute__((noinline))
int exercise_win32_allocs(int selector) {
    int total = 0;
    HANDLE heap = GetProcessHeap();

    char *hbuf = (char *)HeapAlloc(heap, HEAP_ZERO_MEMORY, 64);
    if (hbuf != NULL) {
        lstrcpyA(hbuf, "win32_heap");
        int hlen = lstrlenA(hbuf);
        total += hlen;
        HeapFree(heap, 0, hbuf);
    }

    if (selector > 1) {
        char *hbuf_raw = (char *)HeapAlloc(heap, 0, 32);
        if (hbuf_raw != NULL) {
            hbuf_raw[0] = 'R';
            total += (int)(unsigned char)hbuf_raw[0];
            HeapFree(heap, 0, hbuf_raw);
        }
    }

    char *vbuf = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (vbuf != NULL) {
        vbuf[0] = 'V';
        total += (int)(unsigned char)vbuf[0];
        VirtualFree(vbuf, 0, MEM_RELEASE);
    }

    HGLOBAL gbuf = GlobalAlloc(GMEM_FIXED | GMEM_ZEROINIT, 64);
    if (gbuf != NULL) {
        char *gp = (char *)gbuf;
        gp[0] = 'G';
        total += (int)(unsigned char)gp[0];
        GlobalFree(gbuf);
    }

    volatile int sink = total;
    (void)sink;
    return total;
}

__attribute__((noinline))
int exercise_win32_crt_and_env(void) {
    int total = 0;

    char sec_str[32];
    errno_t err_str = strcpy_s(sec_str, sizeof(sec_str), "win32_safe");
    if (err_str == 0) {
        total += lstrlenA(sec_str);
    }

    char sec_mem[32];
    const char src_bytes[8] = {'W', 'i', 'n', '\0', '3', '2', '!', '\0'};
    errno_t err_mem = memcpy_s(sec_mem, sizeof(sec_mem), src_bytes, sizeof(src_bytes));
    if (err_mem == 0) {
        total += (int)(unsigned char)sec_mem[0];
    }

    char env_buf[128];
    env_buf[0] = '\0';
    DWORD env_len = GetEnvironmentVariableA("PATH", env_buf, (DWORD)sizeof(env_buf));
    total += (int)(env_len & 0xFFu);

    volatile int sink = total;
    (void)sink;
    return total;
}

int main(int argc, char **argv) {
    (void)argv;

    volatile int guard = argc;
    int a = large_stack_probe(guard);
    int b = exercise_win32_allocs(guard);
    int c = exercise_win32_crt_and_env();
    int total = a + b + c;

    volatile int main_sink = total;
    (void)main_sink;
    return total;
}
