package com.bai.worker;

import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.StatusEnums.ScopeKind;
import com.bai.env.AbsEnv;
import com.bai.env.Context;
import com.bai.solver.CFG;
import com.bai.solver.FinalizedOpFact;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.FrozenPcodeView;
import com.bai.solver.OpFactObserver;
import com.bai.solver.PurePcodeTransfer;
import com.bai.util.RunSession;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Segmented, read-only post-convergence replay coordinator over {@link FrozenNativeFacts}.
 * Executes {@link PurePcodeTransfer#forReplay} per requested scope in deterministic order and
 * streams {@link FinalizedOpFact} records to registered {@link OpFactObserver}s in O(1) memory
 * without mutating {@link FrozenNativeFacts} or converged {@link AbsEnv} states (§5, §7, §8).
 */
public final class ScopeReplayCoordinator {

    private final FrozenNativeFacts facts;

    /**
     * Creates a coordinator bound to immutable post-convergence {@code facts}.
     */
    public ScopeReplayCoordinator(FrozenNativeFacts facts) {
        this.facts = Objects.requireNonNull(facts, "facts");
    }

    /**
     * Returns the immutable {@link FrozenNativeFacts} snapshot backing this coordinator.
     */
    public FrozenNativeFacts facts() {
        return facts;
    }

    /**
     * Streams finalized operation facts across all converged contexts in deterministic {@link ContextId} order.
     *
     * @return total number of {@link FinalizedOpFact} records delivered
     */
    public long replayAll(OpFactObserver observer) {
        Objects.requireNonNull(observer, "observer");
        long total = 0L;
        for (Context ctx : facts.contexts()) {
            if (isCancelled()) {
                break;
            }
            total += replayContext(ctx, observer);
        }
        return total;
    }

    /**
     * Streams finalized operation facts restricted to {@code scopeId}.
     * {@link ScopeKind#DECOMPILER_LOCAL} belongs to the decompiler namespace and yields {@code 0}.
     *
     * @return total number of {@link FinalizedOpFact} records delivered
     */
    public long replayScope(ScopeId scopeId, OpFactObserver observer) {
        Objects.requireNonNull(scopeId, "scopeId");
        Objects.requireNonNull(observer, "observer");
        return switch (scopeId.kind()) {
            case RUN -> replayAll(observer);
            case FUNCTION -> replayFunction(scopeId.functionId(), observer);
            case CONTEXT -> replayContext(scopeId.contextId(), observer);
            case DECOMPILER_LOCAL -> 0L;
        };
    }

    /**
     * Streams finalized operation facts across all converged contexts belonging to {@code functionId}.
     *
     * @return total number of {@link FinalizedOpFact} records delivered
     */
    public long replayFunction(FunctionId functionId, OpFactObserver observer) {
        Objects.requireNonNull(observer, "observer");
        if (functionId == null) {
            return 0L;
        }
        long total = 0L;
        for (Context ctx : facts.contextsForFunctionId(functionId)) {
            if (isCancelled()) {
                break;
            }
            total += replayContext(ctx, observer);
        }
        return total;
    }

    /**
     * Streams finalized operation facts across all converged contexts belonging to {@code function}.
     *
     * @return total number of {@link FinalizedOpFact} records delivered
     */
    public long replayFunction(Function function, OpFactObserver observer) {
        Objects.requireNonNull(observer, "observer");
        if (function == null) {
            return 0L;
        }
        long total = 0L;
        for (Context ctx : facts.contextsForFunction(function)) {
            if (isCancelled()) {
                break;
            }
            total += replayContext(ctx, observer);
        }
        return total;
    }

    /**
     * Streams finalized operation facts for the single converged {@code contextId}.
     *
     * @return total number of {@link FinalizedOpFact} records delivered
     */
    public long replayContext(ContextId contextId, OpFactObserver observer) {
        Objects.requireNonNull(observer, "observer");
        if (contextId == null) {
            return 0L;
        }
        Context ctx = facts.context(contextId);
        return replayContext(ctx, observer);
    }

    /**
     * Streams finalized operation facts for a single converged {@link Context} in deterministic
     * ascending {@link Address} order without mutating {@code context} or its stored {@link AbsEnv}s.
     *
     * @return total number of {@link FinalizedOpFact} records delivered
     */
    public long replayContext(Context context, OpFactObserver observer) {
        Objects.requireNonNull(observer, "observer");
        if (context == null || context.getAbsEnvIn() == null || context.getAbsEnvIn().isEmpty()) {
            return 0L;
        }
        List<Map.Entry<Address, AbsEnv>> sortedEntries = new ArrayList<>(context.getAbsEnvIn().entrySet());
        sortedEntries.sort(Map.Entry.comparingByKey(Comparator.nullsLast(Address::compareTo)));

        long[] emittedCount = new long[]{0L};
        OpFactObserver countingObserver = fact -> {
            if (fact != null) {
                emittedCount[0]++;
                observer.onOpFact(fact);
            }
        };

        PurePcodeTransfer transfer = PurePcodeTransfer.forReplay(
                context,
                facts.readOnlyRunContext(),
                facts.pcodeView(),
                facts.resolvedCallSiteIndex(),
                countingObserver);

        Function fn = context.getFunction();
        CFG cfg = fn != null ? facts.cfg(fn) : null;
        FrozenPcodeView pcodeView = facts.pcodeView();
        Set<Address> replayedAddrs = new HashSet<>();

        for (Map.Entry<Address, AbsEnv> entry : sortedEntries) {
            if (isCancelled()) {
                break;
            }
            Address addr = entry.getKey();
            AbsEnv inEnv = entry.getValue();
            if (addr == null || inEnv == null) {
                continue;
            }
            Address cur = addr;
            AbsEnv curInEnv = new AbsEnv(inEnv);
            while (cur != null && replayedAddrs.add(cur)) {
                if (isCancelled()) {
                    break;
                }
                // Pass a fresh copy of curInEnv and discard InstructionResult immediately for O(1) memory streaming.
                AbsEnv outEnv = transfer.executeInstruction(cur, new AbsEnv(curInEnv)).outEnv();
                Address next = cfg != null ? context.nextNonRetainedSuccessor(cfg, cur, pcodeView) : null;
                if (next == null) {
                    break;
                }
                cur = next;
                curInEnv = outEnv;
            }
        }
        return emittedCount[0];
    }

    private boolean isCancelled() {
        RunSession session = facts.runSession();
        if (session == null) {
            return false;
        }
        TaskMonitor monitor = session.getTaskMonitor();
        return monitor != null && monitor.isCancelled();
    }
}
