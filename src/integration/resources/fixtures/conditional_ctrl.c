/*
 * Fixture: conditional_ctrl.c
 * Exercises S02 control dependence from argc > 2 while keeping unrelated
 * computations outside the branch's control-dependence region.
 */

__attribute__((noinline))
int conditional_select(int n) {
    int unrelated_a = 7;
    int unrelated_b = 13;
    int unrelated_sum = unrelated_a + unrelated_b;
    volatile int unrelated_sink = unrelated_sum;
    (void)unrelated_sink;

    int chosen = 0;
    if (n > 2) {
        chosen = 100;
    } else {
        chosen = 200;
    }
    volatile int cond_sink = chosen;
    (void)cond_sink;
    return chosen;
}

int main(int argc, char **argv) {
    (void)argv;

    int base = 3;
    int independent = base + 4;
    volatile int indep_sink = independent;
    (void)indep_sink;

    int out = 1;
    if (argc > 2) {
        out = conditional_select(argc);
    }
    volatile int main_sink = out;
    (void)main_sink;
    return out;
}
