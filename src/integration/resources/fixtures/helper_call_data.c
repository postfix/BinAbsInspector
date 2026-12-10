/*
 * Fixture: helper_call_data.c
 * Exercises N05 ABI pointer passing, Local(caller) out-parameter adoption,
 * and S05 symmetric caller-to-callee and callee-to-caller CONTEXT slicing.
 */

__attribute__((noinline))
int helper(const int *in_ptr, int *out_ptr) {
    int v = *in_ptr;
    int computed = v * 3 + 7;
    *out_ptr = computed;
    volatile int helper_sink = computed;
    (void)helper_sink;
    return computed + 1;
}

int main(int argc, char **argv) {
    (void)argv;

    int x = argc + 10;
    int y;
    int ret = helper(&x, &y);
    int combined = y + ret;
    volatile int main_sink = combined;
    (void)main_sink;
    return combined;
}
