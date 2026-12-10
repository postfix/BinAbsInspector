/*
 * Fixture: loop_multi_exit.c
 * Exercises bounded loop WTO convergence, loop-carried data dependence,
 * and multi-exit control dependence via an early break.
 */

__attribute__((noinline))
int bounded_loop_early_exit(int target) {
    int acc = 0;
    for (int i = 0; i < 4; i++) {
        if (target == i) {
            break;
        }
        acc = acc + i + 1;
    }
    volatile int sink = acc;
    (void)sink;
    return acc;
}

int main(int argc, char **argv) {
    (void)argv;

    int acc = 0;
    for (int i = 0; i < 4; i++) {
        if (argc == i) {
            break;
        }
        acc = acc + i;
    }

    int helper_res = bounded_loop_early_exit(argc);
    int total = acc + helper_res;
    volatile int main_sink = total;
    (void)main_sink;
    return total;
}
