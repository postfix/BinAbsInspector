package com.bai.solver;

import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.env.Context;
import com.bai.solver.FrozenPcodeView.FrozenInstructionOps;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;

/**
 * Index of resolved call sites built during interprocedural convergence and frozen into
 * {@link FrozenNativeFacts}, mapping {@code (ContextId callerCtx, NativeOpId callOpId)}
 * to resolved direct, indirect, external/IAT, and tail-call targets (§6.3, §8).
 */
public final class ResolvedCallSiteIndex {

    /**
     * Canonical key identifying a call operation inside a calling context.
     */
    public record CallSiteKey(ContextId callerContextId, NativeOpId callOpId)
            implements Comparable<CallSiteKey> {

        private static final Comparator<CallSiteKey> ORDER = Comparator
                .comparing(CallSiteKey::callerContextId)
                .thenComparing(CallSiteKey::callOpId);

        public CallSiteKey {
            Objects.requireNonNull(callerContextId, "callerContextId");
            Objects.requireNonNull(callOpId, "callOpId");
        }

        @Override
        public int compareTo(CallSiteKey other) {
            return ORDER.compare(this, other);
        }
    }

    /**
     * Immutable descriptor for a single resolved call target at a call site.
     */
    public record ResolvedCallTarget(
            Function callee,
            ContextId calleeContextId,
            String externalSymbol,
            boolean indirect,
            boolean tailCall,
            boolean modeled) implements Comparable<ResolvedCallTarget> {

        private static final Comparator<Function> FUNCTION_ORDER = Comparator
                .comparing((Function fn) -> fn != null ? fn.getEntryPoint() : null,
                        Comparator.nullsLast(Address::compareTo))
                .thenComparing((Function fn) -> fn != null ? fn.getName() : null,
                        Comparator.nullsLast(String::compareTo));

        private static final Comparator<ResolvedCallTarget> ORDER = Comparator
                .comparing(ResolvedCallTarget::callee, Comparator.nullsLast(FUNCTION_ORDER))
                .thenComparing(ResolvedCallTarget::calleeContextId, Comparator.nullsLast(ContextId::compareTo))
                .thenComparing(ResolvedCallTarget::externalSymbol, Comparator.nullsLast(String::compareTo))
                .thenComparing(ResolvedCallTarget::indirect)
                .thenComparing(ResolvedCallTarget::tailCall)
                .thenComparing(ResolvedCallTarget::modeled);

        @Override
        public int compareTo(ResolvedCallTarget other) {
            return ORDER.compare(this, other);
        }
    }

    private final TreeMap<CallSiteKey, Set<ResolvedCallTarget>> entries;
    private final boolean frozen;

    /**
     * Creates a new mutable call-site index for convergence.
     */
    public ResolvedCallSiteIndex() {
        this.entries = new TreeMap<>();
        this.frozen = false;
    }

    private ResolvedCallSiteIndex(TreeMap<CallSiteKey, Set<ResolvedCallTarget>> source, boolean frozen) {
        this.entries = new TreeMap<>();
        for (Map.Entry<CallSiteKey, Set<ResolvedCallTarget>> e : source.entrySet()) {
            List<ResolvedCallTarget> sorted = new ArrayList<>(e.getValue());
            sorted.sort(ResolvedCallTarget::compareTo);
            this.entries.put(e.getKey(), Collections.unmodifiableSet(new LinkedHashSet<>(sorted)));
        }
        this.frozen = frozen;
    }

    /**
     * Returns an immutable empty index.
     */
    public static ResolvedCallSiteIndex empty() {
        return new ResolvedCallSiteIndex(new TreeMap<>(), true);
    }

    /**
     * Records a resolved target for {@code (callerCtxId, callOpId)}.
     *
     * @return {@code true} if the target was newly added
     */
    public synchronized boolean record(
            ContextId callerCtxId,
            NativeOpId callOpId,
            ResolvedCallTarget target) {
        if (frozen) {
            throw new UnsupportedOperationException("ResolvedCallSiteIndex is frozen");
        }
        Objects.requireNonNull(callerCtxId, "callerCtxId");
        Objects.requireNonNull(callOpId, "callOpId");
        Objects.requireNonNull(target, "target");
        CallSiteKey key = new CallSiteKey(callerCtxId, callOpId);
        return entries.computeIfAbsent(key, ignored -> new LinkedHashSet<>()).add(target);
    }

    /**
     * Convenience helper converting {@link Context} instances to {@link ContextId}s and recording.
     */
    public boolean record(
            Context callerCtx,
            NativeOpId callOpId,
            Function callee,
            Context calleeCtx,
            String externalSymbol,
            boolean indirect,
            boolean tailCall,
            boolean modeled) {
        ContextId callerId = toContextId(callerCtx);
        if (callerId == null || callOpId == null) {
            return false;
        }
        ContextId calleeId = toContextId(calleeCtx);
        return record(
                callerId,
                callOpId,
                new ResolvedCallTarget(callee, calleeId, externalSymbol, indirect, tailCall, modeled));
    }

    /**
     * Returns an unmodifiable deterministically ordered set of resolved targets for {@code (callerCtxId, callOpId)}.
     */
    public synchronized Set<ResolvedCallTarget> targets(ContextId callerCtxId, NativeOpId callOpId) {
        if (callerCtxId == null || callOpId == null) {
            return Collections.emptySet();
        }
        Set<ResolvedCallTarget> existing = entries.get(new CallSiteKey(callerCtxId, callOpId));
        if (existing == null || existing.isEmpty()) {
            return Collections.emptySet();
        }
        if (frozen) {
            return existing;
        }
        List<ResolvedCallTarget> sorted = new ArrayList<>(existing);
        sorted.sort(ResolvedCallTarget::compareTo);
        return Collections.unmodifiableSet(new LinkedHashSet<>(sorted));
    }

    /**
     * Returns all call-site keys recorded for {@code callerCtxId}.
     */
    public synchronized Set<CallSiteKey> keysForContext(ContextId callerCtxId) {
        if (callerCtxId == null || entries.isEmpty()) {
            return Collections.emptySet();
        }
        Set<CallSiteKey> matching = new LinkedHashSet<>();
        for (CallSiteKey key : entries.keySet()) {
            if (callerCtxId.equals(key.callerContextId())) {
                matching.add(key);
            }
        }
        return Collections.unmodifiableSet(matching);
    }

    /**
     * Returns an unmodifiable canonically sorted view of all recorded call sites and targets.
     */
    public synchronized Map<CallSiteKey, Set<ResolvedCallTarget>> entries() {
        Map<CallSiteKey, Set<ResolvedCallTarget>> snapshot = new LinkedHashMap<>();
        for (Map.Entry<CallSiteKey, Set<ResolvedCallTarget>> e : entries.entrySet()) {
            if (frozen) {
                snapshot.put(e.getKey(), e.getValue());
            } else {
                List<ResolvedCallTarget> sorted = new ArrayList<>(e.getValue());
                sorted.sort(ResolvedCallTarget::compareTo);
                snapshot.put(e.getKey(), Collections.unmodifiableSet(new LinkedHashSet<>(sorted)));
            }
        }
        return Collections.unmodifiableMap(snapshot);
    }

    /**
     * Returns the number of distinct call sites indexed.
     */
    public synchronized int size() {
        return entries.size();
    }

    /**
     * Returns the total number of resolved call targets across all indexed call sites.
     */
    public synchronized int totalTargets() {
        int count = 0;
        for (Set<ResolvedCallTarget> targets : entries.values()) {
            count += targets.size();
        }
        return count;
    }

    /**
     * Returns {@code true} if no call sites have been indexed.
     */
    public synchronized boolean isEmpty() {
        return entries.isEmpty();
    }

    /**
     * Returns {@code true} if this index is frozen against further mutations.
     */
    public boolean isFrozen() {
        return frozen;
    }

    /**
     * Returns an immutable frozen copy of this index suitable for {@link FrozenNativeFacts}.
     */
    public synchronized ResolvedCallSiteIndex frozenCopy() {
        if (frozen) {
            return this;
        }
        return new ResolvedCallSiteIndex(this.entries, true);
    }

    /**
     * Converts a Ghidra {@link Function} to its canonical {@link FunctionId}, or {@code null} if absent.
     */
    public static FunctionId toFunctionId(Function fn) {
        if (fn == null || fn.getEntryPoint() == null) {
            return null;
        }
        Address entry = fn.getEntryPoint();
        AddressSpace spaceObj = entry.getAddressSpace();
        String space = (spaceObj != null && spaceObj.getName() != null && !spaceObj.getName().isBlank())
                ? spaceObj.getName()
                : "ram";
        return new FunctionId(space, "0x" + Long.toHexString(entry.getOffset()));
    }

    /**
     * Converts a solver {@link Context} to its canonical {@link ContextId}, or {@code null} if invalid.
     */
    public static ContextId toContextId(Context ctx) {
        if (ctx == null) {
            return null;
        }
        FunctionId fnId = toFunctionId(ctx.getFunction());
        if (fnId == null) {
            return null;
        }
        long[] cs = ctx.getCallString();
        List<String> hex = new ArrayList<>();
        if (cs != null) {
            for (long addr : cs) {
                if (addr != 0L) {
                    hex.add("0x" + Long.toHexString(addr));
                }
            }
        }
        return new ContextId(fnId, hex);
    }

    /**
     * Resolves the canonical {@link NativeOpId} for {@code pcode} using {@code pcodeView} when available.
     */
    public static NativeOpId resolveOpId(FrozenPcodeView pcodeView, PcodeOp pcode) {
        if (pcode == null || pcode.getSeqnum() == null || pcode.getSeqnum().getTarget() == null) {
            return null;
        }
        Address addr = pcode.getSeqnum().getTarget();
        if (pcodeView != null) {
            FrozenInstructionOps instrOps = pcodeView.get(addr);
            if (instrOps != null) {
                for (int i = 0; i < instrOps.opCount(); i++) {
                    if (instrOps.op(i) == pcode) {
                        return instrOps.opId(i);
                    }
                }
                for (int i = 0; i < instrOps.opCount(); i++) {
                    PcodeOp candidate = instrOps.op(i);
                    if (candidate.getOpcode() == pcode.getOpcode()
                            && candidate.getSeqnum() != null
                            && candidate.getSeqnum().getTime() == pcode.getSeqnum().getTime()) {
                        return instrOps.opId(i);
                    }
                }
            }
        }
        int ordinal = Math.max(0, pcode.getSeqnum().getTime());
        return FrozenPcodeView.nativeOpId(addr, ordinal);
    }
}
