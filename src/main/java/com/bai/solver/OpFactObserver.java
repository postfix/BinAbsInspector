package com.bai.solver;

/**
 * Streaming read-only observer notified with {@link FinalizedOpFact} records during
 * post-convergence replay ({@code ScopeReplayCoordinator}).
 */
@FunctionalInterface
public interface OpFactObserver {

    OpFactObserver NOOP = fact -> {
    };

    void onOpFact(FinalizedOpFact fact);
}
