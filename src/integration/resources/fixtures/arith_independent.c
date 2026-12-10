/*
 * Fixture: arith_independent.c
 * Exercises benign constant arithmetic (non-SP/PC INT_ADD yielding a singleton
 * Global-region constant for BenignArithmeticPropertyChecker) alongside an
 * independent input-dependent computation via a non-inlined helper.
 */

__attribute__((noinline))
int compute_dependent(int v) {
    int offset = 5;
    int res = v + offset;
    return res;
}

int main(int argc, char **argv) {
    (void)argv;

    /* Benign constant arithmetic independent of user input. */
    int a = 10;
    int b = 20;
    int benign = a + b;
    volatile int benign_sink = benign;
    (void)benign_sink;

    /* Separate input-dependent computation. */
    int x = argc;
    int y = compute_dependent(x);
    int z = y + 3;
    volatile int dep_sink = z;
    (void)dep_sink;

    return z;
}
