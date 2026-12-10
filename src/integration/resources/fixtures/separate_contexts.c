/*
 * Fixture: separate_contexts.c
 * Exercises context-sensitive separation (Context, ContextTransitionTable,
 * S05 CONTEXT scope) across two distinct call sites to the same helper.
 */

__attribute__((noinline))
int compute(int v) {
    int scaled = v * 2 + 1;
    volatile int compute_sink = scaled;
    (void)compute_sink;
    return scaled;
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;

    int first = compute(10);
    int second = compute(42);
    int sum = first + second;
    volatile int main_sink = sum;
    (void)main_sink;
    return sum;
}
