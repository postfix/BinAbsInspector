/*
 * Fixture: reassign_merge.c
 * Exercises branch reassignment and merge before use, plus a prior assignment
 * killed on both branches that must not appear in backward data slices.
 */

__attribute__((noinline))
int merge_paths(int flag) {
    int prior_dead = 111;
    int val = prior_dead; /* Killed on both branches below. */
    if (flag > 1) {
        val = 10;
    } else {
        val = 20;
    }
    int merged = val + 1;
    volatile int sink = merged;
    (void)sink;
    return merged;
}

int main(int argc, char **argv) {
    (void)argv;

    int prior_main = 999;
    int result = prior_main; /* Killed on both branches below. */
    if (argc > 1) {
        result = merge_paths(argc);
    } else {
        result = 42;
    }

    volatile int out_sink = result;
    (void)out_sink;
    return result;
}
