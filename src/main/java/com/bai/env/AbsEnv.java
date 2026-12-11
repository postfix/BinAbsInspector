package com.bai.env;

import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.env.ClobberState.ClobberSpan;
import com.bai.env.FlagGuardMap.GuardEntry;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.env.region.Local;
import com.bai.env.region.Reg;
import com.bai.env.region.RegionBase;
import com.bai.util.GlobalState;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.lang.Register;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NavigableSet;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import org.javimmutable.collections.Holder;
import org.javimmutable.collections.JImmutableMap.Entry;
import org.javimmutable.collections.tree.JImmutableTreeMap;

/**
 * Persistent abstract environment combining {@code envMap} ({@link ALoc} -> {@link KSet})
 * with immutable {@link ClobberState}, {@link HeapStateMap}, and {@link FlagGuardMap} (§6.2).
 */
public class AbsEnv {

    /**
     * Immutable value snapshot used as an exact cache key for {@code ConstraintSolver}.
     */
    public record Snapshot(
            JImmutableTreeMap<ALoc, KSet> envMap,
            ClobberState clobberState,
            HeapStateMap heapStateMap,
            FlagGuardMap flagGuardMap) {

        public Snapshot {
            envMap = envMap == null ? JImmutableTreeMap.of() : envMap;
            clobberState = clobberState == null ? ClobberState.EMPTY : clobberState;
            heapStateMap = heapStateMap == null ? HeapStateMap.EMPTY : heapStateMap;
            flagGuardMap = flagGuardMap == null ? FlagGuardMap.EMPTY : flagGuardMap;
        }
    }

    /**
     * Result of two-sided lattice join returning the merged environment and whether {@code lhs} changed.
     */
    public record JoinResult(AbsEnv merged, boolean changed) {
    }

    private JImmutableTreeMap<ALoc, KSet> envMap;
    private ClobberState clobberState;
    private HeapStateMap heapStateMap;
    private FlagGuardMap flagGuardMap;

    /**
     * Constructor for an empty reachable abstract environment.
     */
    public AbsEnv() {
        this.envMap = JImmutableTreeMap.of();
        this.clobberState = ClobberState.EMPTY;
        this.heapStateMap = HeapStateMap.EMPTY;
        this.flagGuardMap = FlagGuardMap.EMPTY;
    }

    /**
     * Shallow copy constructor from another {@link AbsEnv} (treats {@code null} as empty).
     */
    public AbsEnv(AbsEnv other) {
        if (other == null) {
            this.envMap = JImmutableTreeMap.of();
            this.clobberState = ClobberState.EMPTY;
            this.heapStateMap = HeapStateMap.EMPTY;
            this.flagGuardMap = FlagGuardMap.EMPTY;
        } else {
            this.envMap = other.envMap;
            this.clobberState = other.clobberState;
            this.heapStateMap = other.heapStateMap;
            this.flagGuardMap = other.flagGuardMap;
        }
    }

    /**
     * Constructor with an inner {@code envMap}.
     */
    public AbsEnv(JImmutableTreeMap<ALoc, KSet> envMap) {
        this(envMap, ClobberState.EMPTY, HeapStateMap.EMPTY, FlagGuardMap.EMPTY);
    }

    /**
     * Full constructor with all persistent environment components.
     */
    public AbsEnv(
            JImmutableTreeMap<ALoc, KSet> envMap,
            ClobberState clobberState,
            HeapStateMap heapStateMap,
            FlagGuardMap flagGuardMap) {
        this.envMap = envMap == null ? JImmutableTreeMap.of() : envMap;
        this.clobberState = clobberState == null ? ClobberState.EMPTY : clobberState;
        this.heapStateMap = heapStateMap == null ? HeapStateMap.EMPTY : heapStateMap;
        this.flagGuardMap = flagGuardMap == null ? FlagGuardMap.EMPTY : flagGuardMap;
    }

    /**
     * Getter for the inner map.
     */
    public JImmutableTreeMap<ALoc, KSet> getEnvMap() {
        return envMap;
    }

    public ClobberState getClobberState() {
        return clobberState;
    }

    public void setClobberState(ClobberState clobberState) {
        this.clobberState = clobberState == null ? ClobberState.EMPTY : clobberState;
    }

    public HeapStateMap getHeapStateMap() {
        return heapStateMap;
    }

    public void setHeapStateMap(HeapStateMap heapStateMap) {
        this.heapStateMap = heapStateMap == null ? HeapStateMap.EMPTY : heapStateMap;
    }

    public FlagGuardMap getFlagGuardMap() {
        return flagGuardMap;
    }

    public void setFlagGuardMap(FlagGuardMap flagGuardMap) {
        this.flagGuardMap = flagGuardMap == null ? FlagGuardMap.EMPTY : flagGuardMap;
    }

    /**
     * Returns an immutable value {@link Snapshot} independent of future mutations to this {@link AbsEnv}.
     */
    public Snapshot snapshot() {
        return new Snapshot(envMap, clobberState, heapStateMap, flagGuardMap);
    }

    /**
     * Constructs an {@link AbsEnv} from a previously captured {@link Snapshot}.
     */
    public static AbsEnv fromSnapshot(Snapshot snapshot) {
        Objects.requireNonNull(snapshot, "snapshot");
        return new AbsEnv(
                snapshot.envMap(),
                snapshot.clobberState(),
                snapshot.heapStateMap(),
                snapshot.flagGuardMap());
    }

    /**
     * Two-sided lattice join supporting {@code ⊥_env = null} ({@code ⊥_env ⊔ E = E}).
     */
    public static JoinResult joinWithChange(AbsEnv a, AbsEnv b) {
        if (a == null && b == null) {
            return new JoinResult(null, false);
        }
        if (a == null) {
            return new JoinResult(new AbsEnv(b), true);
        }
        if (b == null) {
            return new JoinResult(new AbsEnv(a), false);
        }
        return a.joinWithChange(b);
    }

    /**
     * Two-sided interval-splitting join of {@code this} and {@code other} across {@code envMap},
     * {@link ClobberState}, {@link HeapStateMap}, and {@link FlagGuardMap}.
     */
    public JoinResult joinWithChange(AbsEnv other) {
        if (other == null) {
            return new JoinResult(this, false);
        }
        if (this == other) {
            return new JoinResult(this, false);
        }
        if (this.envMap == other.envMap
                && this.clobberState.equals(other.clobberState)
                && this.heapStateMap.equals(other.heapStateMap)
                && this.flagGuardMap.equals(other.flagGuardMap)) {
            return new JoinResult(this, false);
        }

        ClobberState mergedClobber = this.clobberState.join(other.clobberState);
        HeapStateMap mergedHeap = this.heapStateMap.join(other.heapStateMap);
        FlagGuardMap mergedFlags = this.flagGuardMap.join(other.flagGuardMap);

        Map<RegionBase, List<Entry<ALoc, KSet>>> lhsByRegion = groupEntriesByRegion(this.envMap);
        Map<RegionBase, List<Entry<ALoc, KSet>>> rhsByRegion = groupEntriesByRegion(other.envMap);

        NavigableSet<RegionBase> regions = new TreeSet<>(ALoc.REGION_COMPARATOR);
        regions.addAll(lhsByRegion.keySet());
        regions.addAll(rhsByRegion.keySet());
        regions.addAll(this.clobberState.getRegions());
        regions.addAll(other.clobberState.getRegions());

        JImmutableTreeMap<ALoc, KSet> mergedEnvMap = this.envMap;
        boolean envMapChanged = false;

        for (RegionBase region : regions) {
            List<Entry<ALoc, KSet>> lhsEntries = lhsByRegion.getOrDefault(region, Collections.emptyList());
            List<Entry<ALoc, KSet>> rhsEntries = rhsByRegion.getOrDefault(region, Collections.emptyList());
            List<ClobberSpan> lhsClobbers = this.clobberState.getSpans(region);
            List<ClobberSpan> rhsClobbers = other.clobberState.getSpans(region);

            if (lhsClobbers.isEmpty() && rhsClobbers.isEmpty() && entriesEqual(lhsEntries, rhsEntries)) {
                continue;
            }

            NavigableSet<Long> boundaries = new TreeSet<>();
            addEntryBoundaries(lhsEntries, boundaries);
            addEntryBoundaries(rhsEntries, boundaries);
            addClobberBoundaries(lhsClobbers, boundaries);
            addClobberBoundaries(rhsClobbers, boundaries);
            if (region.isLocal() && !boundaries.isEmpty() && boundaries.first() < 0L && boundaries.last() > 0L) {
                boundaries.add(0L);
            }

            if (boundaries.size() < 2) {
                continue;
            }

            Long[] pts = boundaries.toArray(new Long[0]);
            List<ALoc> toDelete = null;
            List<ALoc> assignLocs = null;
            List<KSet> assignVals = null;
            ALoc lastDeletedLhs = null;

            int lhsIdx = 0;
            int rhsIdx = 0;
            int lhsClobIdx = 0;
            int rhsClobIdx = 0;

            for (int i = 0; i < pts.length - 1; i++) {
                long segBegin = pts[i];
                long segEnd = pts[i + 1];
                if (segBegin >= segEnd) {
                    continue;
                }
                int segLen = safeSpanLen(segBegin, segEnd);

                while (lhsIdx < lhsEntries.size()
                        && (lhsEntries.get(lhsIdx).getKey().begin + lhsEntries.get(lhsIdx).getKey().len) <= segBegin) {
                    lhsIdx++;
                }
                Entry<ALoc, KSet> lhsMatch = (lhsIdx < lhsEntries.size()
                        && lhsEntries.get(lhsIdx).getKey().begin < segEnd)
                        ? lhsEntries.get(lhsIdx)
                        : null;

                while (rhsIdx < rhsEntries.size()
                        && (rhsEntries.get(rhsIdx).getKey().begin + rhsEntries.get(rhsIdx).getKey().len) <= segBegin) {
                    rhsIdx++;
                }
                Entry<ALoc, KSet> rhsMatch = (rhsIdx < rhsEntries.size()
                        && rhsEntries.get(rhsIdx).getKey().begin < segEnd)
                        ? rhsEntries.get(rhsIdx)
                        : null;

                while (lhsClobIdx < lhsClobbers.size() && lhsClobbers.get(lhsClobIdx).end() <= segBegin) {
                    lhsClobIdx++;
                }
                boolean inLhsClobber = lhsClobIdx < lhsClobbers.size()
                        && lhsClobbers.get(lhsClobIdx).begin() < segEnd;

                while (rhsClobIdx < rhsClobbers.size() && rhsClobbers.get(rhsClobIdx).end() <= segBegin) {
                    rhsClobIdx++;
                }
                boolean inRhsClobber = rhsClobIdx < rhsClobbers.size()
                        && rhsClobbers.get(rhsClobIdx).begin() < segEnd;

                boolean lhsExact = lhsMatch != null
                        && lhsMatch.getKey().begin == segBegin
                        && (lhsMatch.getKey().begin + lhsMatch.getKey().len) == segEnd;

                if (inLhsClobber || inRhsClobber) {
                    if (lhsMatch != null && !lhsMatch.getKey().equals(lastDeletedLhs)) {
                        if (toDelete == null) {
                            toDelete = new ArrayList<>();
                        }
                        toDelete.add(lhsMatch.getKey());
                        lastDeletedLhs = lhsMatch.getKey();
                    }
                    // Maintain envMap ∩ ClobberState = ∅ and preserve monotonicity when opposing branch may be uninit.
                    boolean extraMayUninit = false;
                    if (!inLhsClobber && resolveSegmentMayUninit(region, segBegin, lhsMatch)) {
                        extraMayUninit = true;
                    }
                    if (!inRhsClobber && resolveSegmentMayUninit(region, segBegin, rhsMatch)) {
                        extraMayUninit = true;
                    }
                    if (extraMayUninit) {
                        mergedClobber = mergedClobber.addSpan(
                                region, segBegin, segEnd, true, ProvenanceSet.empty());
                    }
                    continue;
                }

                if (lhsMatch == null && rhsMatch == null) {
                    continue;
                }

                KSet kLhs = resolveSegmentKSet(region, segBegin, segLen, lhsMatch);
                KSet kRhs = resolveSegmentKSet(region, segBegin, segLen, rhsMatch);
                KSet joined = kLhs.join(kRhs);
                KSet result = joined != null ? joined : kLhs;
                boolean implicitUninit = result.isUninitialized()
                        && !result.isTaint()
                        && isImplicitlyUninitSpan(region, segBegin, segLen);

                if (lhsExact) {
                    KSet oldVal = lhsMatch.getValue();
                    if (implicitUninit) {
                        if (!lhsMatch.getKey().equals(lastDeletedLhs)) {
                            if (toDelete == null) {
                                toDelete = new ArrayList<>();
                            }
                            toDelete.add(lhsMatch.getKey());
                            lastDeletedLhs = lhsMatch.getKey();
                        }
                    } else if (result != oldVal && !result.equals(oldVal)) {
                        if (assignLocs == null) {
                            assignLocs = new ArrayList<>();
                            assignVals = new ArrayList<>();
                        }
                        assignLocs.add(lhsMatch.getKey());
                        assignVals.add(result);
                    }
                } else {
                    if (lhsMatch != null && !lhsMatch.getKey().equals(lastDeletedLhs)) {
                        if (toDelete == null) {
                            toDelete = new ArrayList<>();
                        }
                        toDelete.add(lhsMatch.getKey());
                        lastDeletedLhs = lhsMatch.getKey();
                    }
                    if (!implicitUninit) {
                        ALoc segLoc = ALoc.getALoc(region, segBegin, segLen);
                        if (assignLocs == null) {
                            assignLocs = new ArrayList<>();
                            assignVals = new ArrayList<>();
                        }
                        assignLocs.add(segLoc);
                        assignVals.add(result);
                    }
                }
            }

            if (toDelete != null) {
                for (ALoc delLoc : toDelete) {
                    mergedEnvMap = mergedEnvMap.delete(delLoc);
                    envMapChanged = true;
                }
            }
            if (assignLocs != null) {
                for (int j = 0; j < assignLocs.size(); j++) {
                    mergedEnvMap = mergedEnvMap.assign(assignLocs.get(j), assignVals.get(j));
                    envMapChanged = true;
                }
            }
        }

        if (!envMapChanged
                && mergedClobber.equals(this.clobberState)
                && mergedHeap.equals(this.heapStateMap)
                && mergedFlags.equals(this.flagGuardMap)) {
            return new JoinResult(this, false);
        }
        AbsEnv merged = new AbsEnv(mergedEnvMap, mergedClobber, mergedHeap, mergedFlags);
        return new JoinResult(merged, true);
    }

    /**
     * Join operation for this {@link AbsEnv} and {@code other}.
     * @param other The other AbsEnv to be joined into this one
     * @return null if the joined result is equal to {@code this}, or a new joined {@link AbsEnv} otherwise.
     */
    public AbsEnv join(AbsEnv other) {
        JoinResult jr = joinWithChange(other);
        return jr.changed() ? jr.merged() : null;
    }

    /**
     * Explicitly removes {@code target} from {@code envMap} and {@link ClobberState},
     * splitting any partially overlapping entries without using {@code VALUE_BOT}.
     */
    public void remove(ALoc target) {
        Objects.requireNonNull(target, "target");
        long begin = target.begin;
        long end = begin + target.len;
        clearSpanFromEnvMap(target.region, begin, end);
        this.clobberState = this.clobberState.carveOut(target.region, begin, end);
        this.flagGuardMap = this.flagGuardMap.invalidateALoc(target);
    }

    /**
     * Removes every {@code envMap}, {@link ClobberState}, and {@link FlagGuardMap} entry belonging to {@code region}.
     */
    public void stripRegion(RegionBase region) {
        if (region == null) {
            return;
        }
        List<ALoc> toDelete = new ArrayList<>();
        for (Entry<ALoc, KSet> entry : envMap) {
            if (region.equals(entry.getKey().region)) {
                toDelete.add(entry.getKey());
            }
        }
        for (ALoc key : toDelete) {
            envMap = envMap.delete(key);
        }
        this.clobberState = this.clobberState.stripRegion(region);
        this.flagGuardMap = this.flagGuardMap.invalidateRegion(region);
    }

    /**
     * Update a record with a pair of {@link ALoc} and {@link KSet} inside this {@link AbsEnv}.
     * Storing {@code VALUE_BOT} is forbidden; use {@link #remove(ALoc)} or {@link #stripRegion(RegionBase)}.
     */
    public void set(ALoc newALoc, KSet newKSet, boolean isStrongUpdate) {
        Objects.requireNonNull(newALoc, "newALoc");
        Objects.requireNonNull(newKSet, "newKSet");
        if (newKSet.isBot()) {
            throw new IllegalArgumentException(
                    "Storing VALUE_BOT in AbsEnv is forbidden; use remove(ALoc) or stripRegion(RegionBase)");
        }
        if (!newKSet.isTop() && newALoc.len * 8 != newKSet.getBits()) {
            throw new IllegalArgumentException(
                    "ALoc bit width " + (newALoc.len * 8) + " does not match KSet width " + newKSet.getBits());
        }

        RegionBase region = newALoc.region;
        long newBegin = newALoc.begin;
        long newEnd = newBegin + newALoc.len;
        this.flagGuardMap = this.flagGuardMap.invalidateALoc(newALoc);

        if (isStrongUpdate) {
            boolean hasClobber = this.clobberState.hasOverlap(region, newBegin, newEnd);
            if (!hasClobber) {
                Holder<Entry<ALoc, KSet>> holder = envMap.findEntry(newALoc);
                if (!holder.isEmpty()) {
                    Entry<ALoc, KSet> existing = holder.getValue();
                    if (newALoc.isExactly(existing.getKey())) {
                        KSet oldVal = existing.getValue();
                        boolean implicitUninit = newKSet.isUninitialized()
                                && !newKSet.isTaint()
                                && isImplicitlyUninitSpan(region, newBegin, newALoc.len);
                        if (!implicitUninit && (oldVal == newKSet || oldVal.equals(newKSet))) {
                            return;
                        }
                        if (!implicitUninit) {
                            envMap = envMap.assign(newALoc, newKSet);
                            return;
                        }
                        envMap = envMap.delete(existing.getKey());
                        return;
                    }
                } else if (newKSet.isUninitialized()
                        && !newKSet.isTaint()
                        && isImplicitlyUninitSpan(region, newBegin, newALoc.len)) {
                    return;
                }
            } else {
                this.clobberState = this.clobberState.carveOut(region, newBegin, newEnd);
            }
            clearSpanFromEnvMap(region, newBegin, newEnd);
            assignWithUninitPolicy(newALoc, newKSet);
            return;
        }

        // Weak update: partition [newBegin, newEnd) across ClobberState and envMap/absent spans
        List<ClobberSpan> clobberSpans = this.clobberState.getOverlappingSpans(region, newBegin, newEnd);
        if (clobberSpans.isEmpty()) {
            applyWeakUpdateToUnclobberedSpan(newALoc, newKSet);
            return;
        }

        long cursor = newBegin;
        for (ClobberSpan sp : clobberSpans) {
            if (cursor < sp.begin()) {
                int gapLen = (int) (sp.begin() - cursor);
                KSet gapSlice = newKSet.truncate(cursor - newBegin, gapLen);
                applyWeakUpdateToUnclobberedSpan(ALoc.getALoc(region, cursor, gapLen), gapSlice);
            }
            long overlapBegin = Math.max(cursor, sp.begin());
            long overlapEnd = Math.min(newEnd, sp.end());
            if (overlapBegin < overlapEnd) {
                this.clobberState = this.clobberState.addSpan(
                        region,
                        overlapBegin,
                        overlapEnd,
                        newKSet.mayBeUninitialized(),
                        newKSet.getProvenance());
            }
            cursor = overlapEnd;
        }
        if (cursor < newEnd) {
            int tailLen = (int) (newEnd - cursor);
            KSet tailSlice = newKSet.truncate(cursor - newBegin, tailLen);
            applyWeakUpdateToUnclobberedSpan(ALoc.getALoc(region, cursor, tailLen), tailSlice);
        }
    }

    /**
     * Conservatively clobbers all writable memory targets ({@code Global} writable blocks,
     * existing {@code Heap} regions in {@code HeapStateMap}, and active {@code Local} frames)
     * upon an uncertain {@code STORE}, preserving {@code envMap ∩ ClobberState = ∅} and
     * {@code mayUninit = false} on untouched writable {@code Global} and {@code Local >= 0} spans (§6.2).
     */
    public void clobberWritable(KSet storedVal, Context currentContext) {
        Collection<MemoryBlock> blocks = Collections.emptyList();
        if (GlobalState.currentProgram != null && GlobalState.currentProgram.getMemory() != null) {
            blocks = List.of(GlobalState.currentProgram.getMemory().getBlocks());
        }
        clobberWritable(storedVal, currentContext, blocks);
    }

    /**
     * Full-policy {@link #clobberWritable(KSet, Context)} with explicit {@link MemoryBlock} collection.
     */
    public void clobberWritable(
            KSet storedVal, Context currentContext, Collection<MemoryBlock> memoryBlocks) {
        KSet safeStored = storedVal == null ? KSet.getTop() : storedVal;
        boolean storedMayUninit = safeStored.mayBeUninitialized();
        ProvenanceSet clobberProv = safeStored.getProvenance()
                .markIncomplete(DiagnosticCode.UNCERTAIN_MEMORY_ALIAS);

        // 1. Writable Global blocks (preserve read-only blocks such as .rodata)
        if (memoryBlocks != null) {
            for (MemoryBlock block : memoryBlocks) {
                if (block == null || !block.isWrite()) {
                    continue;
                }
                Address start = block.getStart();
                if (start == null) {
                    continue;
                }
                long begin = start.getOffset();
                long end = computeBlockEnd(block, begin);
                if (begin < end) {
                    clobberSpanWithPolicy(Global.getInstance(), begin, end, storedMayUninit, clobberProv);
                }
            }
        }

        // 2. Existing Heap regions (never retroactively clobbers future allocations)
        Set<Heap> existingHeaps = new LinkedHashSet<>();
        for (Heap.HeapRegionId id : this.heapStateMap.keySet()) {
            existingHeaps.add(Heap.getHeap(id.siteAddress(), id.context()));
        }
        for (Entry<ALoc, KSet> entry : this.envMap) {
            if (entry.getKey().region instanceof Heap heap) {
                existingHeaps.add(heap);
            }
        }
        for (RegionBase region : this.clobberState.getRegions()) {
            if (region instanceof Heap heap) {
                existingHeaps.add(heap);
            }
        }
        for (Heap heap : existingHeaps) {
            HeapStateMap.HeapDescriptor desc = this.heapStateMap.get(heap);
            long size = (desc != null && desc.hasKnownSize()) ? desc.knownSize() : heap.getSize();
            if (size <= 0L) {
                size = Heap.DEFAULT_SIZE;
            }
            clobberSpanWithPolicy(heap, 0L, size, storedMayUninit, clobberProv);
        }

        // 3. Union of active Local frames: envMap ∪ ClobberState ∪ active call-stack Locals ∪ current Local
        Set<Local> activeLocals = new LinkedHashSet<>();
        for (Entry<ALoc, KSet> entry : this.envMap) {
            if (entry.getKey().region instanceof Local local) {
                activeLocals.add(local);
            }
        }
        activeLocals.addAll(this.clobberState.getLocalRegions());
        if (currentContext != null) {
            activeLocals.addAll(currentContext.getActiveCallStackLocals());
            if (currentContext.getFunction() != null) {
                activeLocals.add(Local.getLocal(currentContext.getFunction()));
            }
        }
        for (Local local : activeLocals) {
            long extent = Math.max(local.getFrameExtent(), Local.DEFAULT_SIZE);
            long negBegin = -extent;
            long posEnd = extent;
            for (Entry<ALoc, KSet> entry : collectRegionEntries(this.envMap, local)) {
                negBegin = Math.min(negBegin, entry.getKey().begin);
                posEnd = Math.max(posEnd, entry.getKey().begin + entry.getKey().len);
            }
            for (ClobberSpan sp : this.clobberState.getSpans(local)) {
                negBegin = Math.min(negBegin, sp.begin());
                posEnd = Math.max(posEnd, sp.end());
            }
            if (negBegin < 0L) {
                clobberSpanWithPolicy(local, negBegin, 0L, storedMayUninit, clobberProv);
            }
            if (posEnd > 0L) {
                clobberSpanWithPolicy(local, 0L, posEnd, storedMayUninit, clobberProv);
            }
        }
    }

    /**
     * Adopts post-call {@code callerLocal} state from {@code calleeExitEnv} on return merge (§6.2),
     * preserving non-recursive out-parameter writes without re-joining pre-call {@code UNINITIALIZED},
     * pruning stale caller {@code envMap} entries covered by {@code calleeExitEnv.clobberState},
     * and propagating {@code heapStateMap}.
     */
    public void adoptCallerLocals(AbsEnv calleeExitEnv, Local callerLocal, boolean isRecursive) {
        if (calleeExitEnv == null) {
            return;
        }
        Set<Local> locals = callerLocal == null ? Collections.emptySet() : Set.of(callerLocal);
        adoptCallerLocals(calleeExitEnv, locals, isRecursive);
    }

    /**
     * Multi-caller overload of {@link #adoptCallerLocals(AbsEnv, Local, boolean)}.
     */
    public void adoptCallerLocals(
            AbsEnv calleeExitEnv, Set<Local> callerLocals, boolean isRecursive) {
        if (calleeExitEnv == null) {
            return;
        }
        if (!isRecursive && callerLocals != null && !callerLocals.isEmpty()) {
            for (Local callerLocal : callerLocals) {
                if (callerLocal == null) {
                    continue;
                }
                stripRegion(callerLocal);
                for (Entry<ALoc, KSet> entry : collectRegionEntries(calleeExitEnv.envMap, callerLocal)) {
                    this.envMap = this.envMap.assign(entry.getKey(), entry.getValue());
                }
                for (ClobberSpan sp : calleeExitEnv.clobberState.getSpans(callerLocal)) {
                    this.clobberState = this.clobberState.addSpan(
                            callerLocal, sp.begin(), sp.end(), sp.mayUninit(), sp.provenance());
                }
            }
        } else if (isRecursive) {
            JoinResult joined = this.joinWithChange(calleeExitEnv);
            AbsEnv merged = joined.merged();
            this.envMap = merged.envMap;
            this.clobberState = merged.clobberState;
            this.heapStateMap = merged.heapStateMap;
            this.flagGuardMap = merged.flagGuardMap;
            return;
        }

        // Prune any stale caller envMap entries covered by calleeExitEnv.clobberState across Global/Heap/etc.
        for (RegionBase region : calleeExitEnv.clobberState.getRegions()) {
            for (ClobberSpan sp : calleeExitEnv.clobberState.getSpans(region)) {
                clearSpanFromEnvMap(region, sp.begin(), sp.end());
                this.clobberState = this.clobberState.addSpan(
                        region, sp.begin(), sp.end(), sp.mayUninit(), sp.provenance());
                this.flagGuardMap = this.flagGuardMap.invalidateSpan(region, sp.begin(), sp.end());
            }
        }
        this.heapStateMap = calleeExitEnv.heapStateMap.isEmpty()
                ? this.heapStateMap
                : this.heapStateMap.join(calleeExitEnv.heapStateMap);
    }

    /**
     * Applies cross-instruction zero-flag branch pruning across all surviving copy-aliased
     * {@link ALoc}s in {@link FlagGuardMap}, returning {@code null} if the branch is infeasible.
     */
    public AbsEnv pruneByFlagGuard(ALoc flagOrCondALoc, boolean branchTaken) {
        GuardEntry guard = this.flagGuardMap.getGuard(flagOrCondALoc);
        if (guard == null) {
            return new AbsEnv(this);
        }
        boolean expectZero = (branchTaken == guard.zeroWhenTrue());
        AbsEnv pruned = new AbsEnv(this);
        AbsVal zeroVal = new AbsVal(Global.getInstance(), 0L);
        for (ALoc target : guard.testedALocs()) {
            KSet cur = pruned.get(target);
            if (cur.isUninitialized()) {
                continue;
            }
            if (expectZero) {
                if (cur.isNormal() && !cur.getInnerSet().contains(zeroVal)) {
                    return null;
                }
                int bits = cur.isTop() ? target.len * 8 : cur.getBits();
                KSet narrowedZero = new KSet(bits)
                        .insert(zeroVal)
                        .withProvenance(cur.getProvenance())
                        .withMayUninit(cur.mayBeUninitialized());
                pruned.set(target, narrowedZero, true);
            } else if (cur.isNormal() && cur.getInnerSet().contains(zeroVal)) {
                KSet removed = cur.remove(zeroVal);
                if (removed.isBot()) {
                    return null;
                }
                pruned.set(target, removed, true);
            }
        }
        return pruned;
    }

    /**
     * Byte-interval partition lookup of {@code aLoc} across {@code envMap}, {@link ClobberState},
     * and §6.2 absent-key policies (never returns {@code VALUE_BOT}).
     */
    public KSet get(ALoc aLoc) {
        Objects.requireNonNull(aLoc, "aLoc");
        RegionBase region = aLoc.region;
        long begin = aLoc.begin;
        long end = begin + aLoc.len;

        List<Entry<ALoc, KSet>> envEntries = findOverlappingEnvEntries(region, begin, end);
        List<ClobberSpan> clobberSpans = this.clobberState.getOverlappingSpans(region, begin, end);

        NavigableSet<Long> pts = new TreeSet<>();
        pts.add(begin);
        pts.add(end);
        for (Entry<ALoc, KSet> e : envEntries) {
            long eb = Math.max(begin, e.getKey().begin);
            long ee = Math.min(end, e.getKey().begin + e.getKey().len);
            if (eb < ee) {
                pts.add(eb);
                pts.add(ee);
            }
        }
        for (ClobberSpan sp : clobberSpans) {
            long sb = Math.max(begin, sp.begin());
            long se = Math.min(end, sp.end());
            if (sb < se) {
                pts.add(sb);
                pts.add(se);
            }
        }
        if (region.isLocal() && begin < 0L && end > 0L) {
            pts.add(0L);
        }

        List<KSet> parts = new ArrayList<>(pts.size());
        Long[] bounds = pts.toArray(new Long[0]);
        for (int i = 0; i < bounds.length - 1; i++) {
            long sb = bounds[i];
            long se = bounds[i + 1];
            if (sb >= se) {
                continue;
            }
            int slen = (int) (se - sb);
            parts.add(resolveElementarySpan(region, sb, slen, envEntries, clobberSpans));
        }

        if (parts.size() == 1) {
            return parts.get(0);
        }

        boolean anyTop = false;
        boolean anyUninit = false;
        ProvenanceSet combinedProv = ProvenanceSet.empty();
        long combinedTaints = 0L;
        for (KSet part : parts) {
            combinedProv = combinedProv.union(part.getProvenance());
            combinedTaints |= part.getTaints();
            if (part.mayBeUninitialized()) {
                anyUninit = true;
            }
            if (part.isTop() || part.isUninitialized() || part.isBot()) {
                anyTop = true;
            }
        }
        if (anyTop) {
            KSet top = KSet.getTop(combinedProv, anyUninit);
            return combinedTaints != 0L && top.getTaints() == 0L
                    ? top.setTaints(combinedTaints)
                    : top;
        }

        KSet assembled = parts.get(0);
        for (int i = 1; i < parts.size(); i++) {
            assembled = assembled.concat(parts.get(i));
        }
        return assembled;
    }

    /**
     * Return the entry inside the inner map which intersects with a given {@link ALoc},
     * or {@code null} if no intersection exists in {@code envMap}.
     */
    public Entry<ALoc, KSet> getOverlapEntry(ALoc aLoc) {
        Holder<Entry<ALoc, KSet>> holder = envMap.findEntry(aLoc);
        return holder.getValueOrNull();
    }

    private KSet resolveElementarySpan(
            RegionBase region,
            long sb,
            int slen,
            List<Entry<ALoc, KSet>> envEntries,
            List<ClobberSpan> clobberSpans) {
        for (ClobberSpan sp : clobberSpans) {
            if (sp.begin() <= sb && sp.end() >= sb + slen) {
                return KSet.getTop(
                        sp.provenance().markIncomplete(DiagnosticCode.UNCERTAIN_MEMORY_ALIAS),
                        sp.mayUninit());
            }
        }
        for (Entry<ALoc, KSet> e : envEntries) {
            ALoc oldALoc = e.getKey();
            long oldEnd = oldALoc.begin + oldALoc.len;
            if (oldALoc.begin <= sb && oldEnd >= sb + slen) {
                KSet oldKSet = e.getValue();
                if (oldALoc.begin == sb && oldALoc.len == slen) {
                    return oldKSet;
                }
                return oldKSet.truncate(sb - oldALoc.begin, slen);
            }
        }
        return resolveAbsentSpan(region, sb, slen);
    }

    private KSet resolveAbsentSpan(RegionBase region, long begin, int len) {
        if (region.isGlobal()) {
            return resolveAbsentGlobal(begin, len);
        }
        if (region.isReg() || region.isExternal()) {
            return KSet.getTop();
        }
        if (region.isLocal()) {
            return begin < 0L ? KSet.getUninitialized(len * 8) : KSet.getTop();
        }
        if (region.isHeap() || region.isUnique()) {
            return KSet.getUninitialized(len * 8);
        }
        return KSet.getTop();
    }

    private KSet resolveAbsentGlobal(long begin, int len) {
        if (GlobalState.flatAPI == null) {
            return KSet.getTop();
        }
        Address address = GlobalState.flatAPI.toAddr(begin);
        if (address == null) {
            return KSet.getTop();
        }
        MemoryBlock block = GlobalState.flatAPI.getMemoryBlock(address);
        if (block == null || !block.isRead()) {
            return KSet.getTop();
        }
        if (!block.isWrite()) {
            return block.isInitialized() ? loadFromProgram(begin, len) : KSet.getTop();
        }
        boolean imageBytes = GlobalState.runSession == null
                || GlobalState.runSession.isWritableGlobalsImageBytes();
        if (!imageBytes) {
            return KSet.getTop();
        }
        return block.isInitialized() ? loadFromProgram(begin, len) : KSet.getTop();
    }

    private KSet loadFromProgram(long begin, int len) {
        if (GlobalState.flatAPI == null) {
            return KSet.getTop();
        }
        try {
            Address address = GlobalState.flatAPI.toAddr(begin);
            byte[] buf = GlobalState.flatAPI.getBytes(address, len);
            AbsVal tmp = AbsVal.bytesToAbsVal(Global.getInstance(), buf);
            return new KSet(len * 8).insert(tmp);
        } catch (MemoryAccessException | AddressOutOfBoundsException e) {
            return KSet.getTop();
        }
    }

    private void applyWeakUpdateToUnclobberedSpan(ALoc aLoc, KSet newKSet) {
        Holder<Entry<ALoc, KSet>> holder = envMap.findEntry(aLoc);
        if (holder.isEmpty()) {
            KSet absent = resolveAbsentSpan(aLoc.region, aLoc.begin, aLoc.len);
            KSet joined = absent.join(newKSet);
            KSet result = joined != null ? joined : absent;
            assignWithUninitPolicy(aLoc, result);
            return;
        }
        Entry<ALoc, KSet> oldEntry = holder.getValue();
        ALoc oldALoc = oldEntry.getKey();
        KSet oldKSet = oldEntry.getValue();
        long newBegin = aLoc.begin;
        long newEnd = newBegin + aLoc.len;
        long oldBegin = oldALoc.begin;
        long oldEnd = oldBegin + oldALoc.len;

        if (aLoc.isExactly(oldALoc)) {
            KSet joined = oldKSet.join(newKSet);
            if (joined != null) {
                assignWithUninitPolicy(aLoc, joined);
            }
            return;
        }

        // Partition [Math.min(newBegin, oldBegin), Math.max(newEnd, oldEnd)) across overlapping entry
        long interBegin = Math.max(newBegin, oldBegin);
        long interEnd = Math.min(newEnd, oldEnd);
        RegionBase region = aLoc.region;
        envMap = envMap.delete(oldALoc);

        if (oldBegin < interBegin) {
            int lLen = (int) (interBegin - oldBegin);
            assignWithUninitPolicy(ALoc.getALoc(region, oldBegin, lLen), oldKSet.truncate(0, lLen));
        }
        if (oldEnd > interEnd) {
            int rLen = (int) (oldEnd - interEnd);
            assignWithUninitPolicy(
                    ALoc.getALoc(region, interEnd, rLen),
                    oldKSet.truncate(interEnd - oldBegin, rLen));
        }

        int interLen = (int) (interEnd - interBegin);
        KSet oldInter = oldKSet.truncate(interBegin - oldBegin, interLen);
        KSet newInter = newKSet.truncate(interBegin - newBegin, interLen);
        KSet joinedInter = oldInter.join(newInter);
        assignWithUninitPolicy(
                ALoc.getALoc(region, interBegin, interLen),
                joinedInter != null ? joinedInter : oldInter);

        if (newBegin < interBegin) {
            int lLen = (int) (interBegin - newBegin);
            set(ALoc.getALoc(region, newBegin, lLen), newKSet.truncate(0, lLen), false);
        }
        if (newEnd > interEnd) {
            int rLen = (int) (newEnd - interEnd);
            set(ALoc.getALoc(region, interEnd, rLen), newKSet.truncate(interEnd - newBegin, rLen), false);
        }
    }

    private void clearSpanFromEnvMap(RegionBase region, long begin, long end) {
        if (begin >= end) {
            return;
        }
        long probeBegin = begin;
        while (probeBegin < end) {
            int probeLen = safeSpanLen(probeBegin, end);
            ALoc probe = ALoc.getALoc(region, probeBegin, probeLen);
            Holder<Entry<ALoc, KSet>> holder = envMap.findEntry(probe);
            if (holder.isEmpty()) {
                probeBegin += probeLen;
                continue;
            }
            Entry<ALoc, KSet> oldEntry = holder.getValue();
            ALoc oldALoc = oldEntry.getKey();
            KSet oldKSet = oldEntry.getValue();
            long oldBegin = oldALoc.begin;
            long oldEnd = oldBegin + oldALoc.len;
            envMap = envMap.delete(oldALoc);
            if (oldBegin < begin) {
                int leftLen = (int) (begin - oldBegin);
                assignWithUninitPolicy(
                        ALoc.getALoc(region, oldBegin, leftLen), oldKSet.truncate(0, leftLen));
            }
            if (oldEnd > end) {
                int rightLen = (int) (oldEnd - end);
                assignWithUninitPolicy(
                        ALoc.getALoc(region, end, rightLen), oldKSet.truncate(end - oldBegin, rightLen));
            }
        }
    }

    private void assignWithUninitPolicy(ALoc aLoc, KSet kSet) {
        if (kSet.isBot()) {
            throw new IllegalArgumentException("VALUE_BOT cannot be stored in envMap");
        }
        if (kSet.isUninitialized()
                && !kSet.isTaint()
                && isImplicitlyUninitSpan(aLoc.region, aLoc.begin, aLoc.len)) {
            envMap = envMap.delete(aLoc);
        } else {
            envMap = envMap.assign(aLoc, kSet);
        }
    }

    private static boolean isImplicitlyUninitSpan(RegionBase region, long begin, long len) {
        if (region.isHeap() || region.isUnique()) {
            return true;
        }
        return region.isLocal() && begin + len <= 0L;
    }

    private void clobberSpanWithPolicy(
            RegionBase region,
            long begin,
            long end,
            boolean storedMayUninit,
            ProvenanceSet clobberProv) {
        if (begin >= end) {
            return;
        }
        List<Entry<ALoc, KSet>> entries = findOverlappingEnvEntries(region, begin, end);
        List<ClobberSpan> existingClobbers = this.clobberState.getOverlappingSpans(region, begin, end);

        NavigableSet<Long> pts = new TreeSet<>();
        pts.add(begin);
        pts.add(end);
        for (Entry<ALoc, KSet> e : entries) {
            long eb = Math.max(begin, e.getKey().begin);
            long ee = Math.min(end, e.getKey().begin + e.getKey().len);
            if (eb < ee) {
                pts.add(eb);
                pts.add(ee);
            }
        }
        for (ClobberSpan sp : existingClobbers) {
            long sb = Math.max(begin, sp.begin());
            long se = Math.min(end, sp.end());
            if (sb < se) {
                pts.add(sb);
                pts.add(se);
            }
        }
        if (region.isLocal() && begin < 0L && end > 0L) {
            pts.add(0L);
        }

        Long[] bounds = pts.toArray(new Long[0]);
        for (int i = 0; i < bounds.length - 1; i++) {
            long sb = bounds[i];
            long se = bounds[i + 1];
            if (sb >= se) {
                continue;
            }
            boolean preMayUninit = resolveSpanMayUninit(region, sb, se);
            boolean spanMayUninit = storedMayUninit || preMayUninit;
            clearSpanFromEnvMap(region, sb, se);
            this.clobberState = this.clobberState.addSpan(region, sb, se, spanMayUninit, clobberProv);
        }
        this.flagGuardMap = this.flagGuardMap.invalidateSpan(region, begin, end);
    }

    private boolean resolveSpanMayUninit(RegionBase region, long sb, long se) {
        for (ClobberSpan sp : this.clobberState.getOverlappingSpans(region, sb, se)) {
            if (sp.mayUninit()) {
                return true;
            }
        }
        List<Entry<ALoc, KSet>> entries = findOverlappingEnvEntries(region, sb, se);
        if (!entries.isEmpty()) {
            for (Entry<ALoc, KSet> e : entries) {
                if (e.getKey().begin <= sb && (e.getKey().begin + e.getKey().len) >= se) {
                    return e.getValue().mayBeUninitialized();
                }
            }
        }
        if (region.isHeap() || region.isUnique()) {
            return true;
        }
        if (region.isLocal()) {
            return sb < 0L;
        }
        return false;
    }

    private List<Entry<ALoc, KSet>> findOverlappingEnvEntries(RegionBase region, long begin, long end) {
        if (begin >= end || envMap.isEmpty()) {
            return Collections.emptyList();
        }
        List<Entry<ALoc, KSet>> result = new ArrayList<>();
        for (Entry<ALoc, KSet> entry : envMap) {
            ALoc k = entry.getKey();
            if (!region.equals(k.region)) {
                continue;
            }
            if (k.begin < end && begin < (k.begin + k.len)) {
                result.add(entry);
            }
        }
        return result;
    }

    private static List<Entry<ALoc, KSet>> collectRegionEntries(
            JImmutableTreeMap<ALoc, KSet> map, RegionBase region) {
        if (map.isEmpty()) {
            return Collections.emptyList();
        }
        List<Entry<ALoc, KSet>> result = new ArrayList<>();
        for (Entry<ALoc, KSet> entry : map) {
            if (region.equals(entry.getKey().region)) {
                result.add(entry);
            }
        }
        return result;
    }

    private KSet resolveSegmentKSet(
            RegionBase region, long segBegin, int segLen, Entry<ALoc, KSet> match) {
        if (match == null) {
            return resolveAbsentSpan(region, segBegin, segLen);
        }
        ALoc oldALoc = match.getKey();
        KSet oldKSet = match.getValue();
        if (oldALoc.begin == segBegin && oldALoc.len == segLen) {
            return oldKSet;
        }
        return oldKSet.truncate(segBegin - oldALoc.begin, segLen);
    }

    private static boolean resolveSegmentMayUninit(
            RegionBase region, long segBegin, Entry<ALoc, KSet> match) {
        if (match != null) {
            return match.getValue().mayBeUninitialized();
        }
        if (region.isHeap() || region.isUnique()) {
            return true;
        }
        return region.isLocal() && segBegin < 0L;
    }

    private static Map<RegionBase, List<Entry<ALoc, KSet>>> groupEntriesByRegion(
            JImmutableTreeMap<ALoc, KSet> map) {
        if (map.isEmpty()) {
            return Collections.emptyMap();
        }
        Map<RegionBase, List<Entry<ALoc, KSet>>> grouped = new HashMap<>();
        RegionBase currentRegion = null;
        List<Entry<ALoc, KSet>> currentList = null;
        for (Entry<ALoc, KSet> entry : map) {
            RegionBase region = entry.getKey().region;
            if (!region.equals(currentRegion)) {
                currentRegion = region;
                currentList = grouped.computeIfAbsent(region, ignored -> new ArrayList<>());
            }
            currentList.add(entry);
        }
        return grouped;
    }

    private static boolean entriesEqual(List<Entry<ALoc, KSet>> a, List<Entry<ALoc, KSet>> b) {
        if (a == b) {
            return true;
        }
        if (a.size() != b.size()) {
            return false;
        }
        for (int i = 0; i < a.size(); i++) {
            Entry<ALoc, KSet> ea = a.get(i);
            Entry<ALoc, KSet> eb = b.get(i);
            if (ea == eb) {
                continue;
            }
            if (!ea.getKey().equals(eb.getKey())) {
                return false;
            }
            KSet va = ea.getValue();
            KSet vb = eb.getValue();
            if (va != vb && !Objects.equals(va, vb)) {
                return false;
            }
        }
        return true;
    }

    private static void addEntryBoundaries(List<Entry<ALoc, KSet>> entries, Set<Long> out) {
        for (Entry<ALoc, KSet> e : entries) {
            out.add(e.getKey().begin);
            out.add(e.getKey().begin + e.getKey().len);
        }
    }

    private static void addClobberBoundaries(List<ClobberSpan> spans, Set<Long> out) {
        for (ClobberSpan sp : spans) {
            out.add(sp.begin());
            out.add(sp.end());
        }
    }

    private static int safeSpanLen(long begin, long end) {
        long diff = end - begin;
        if (diff <= 0L) {
            return 1;
        }
        return diff > Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) diff;
    }

    private static long computeBlockEnd(MemoryBlock block, long begin) {
        Address endAddr = block.getEnd();
        if (endAddr != null) {
            long inclusiveEnd = endAddr.getOffset();
            if (inclusiveEnd >= begin && inclusiveEnd < Long.MAX_VALUE) {
                return inclusiveEnd + 1L;
            }
        }
        long size = block.getSize();
        return size > 0L ? begin + size : begin;
    }

    private void writeEntry(StringBuilder sb, ALoc aLoc, KSet kSet) {
        sb.append(aLoc).append(" -> ").append(kSet).append("\n");
    }

    private void writeRegEntry(StringBuilder sb, ALoc aLoc, KSet kSet) {
        if (GlobalState.currentProgram == null || GlobalState.flatAPI == null) {
            writeEntry(sb, aLoc, kSet);
            return;
        }
        Register register = GlobalState.currentProgram.getLanguage()
                .getRegister(GlobalState.flatAPI.getAddressFactory().getRegisterSpace(), aLoc.getBegin(),
                        aLoc.getLen());
        if (register == null) {
            return;
        }
        if (!register.isBaseRegister()) {
            Register parentReg = register.getParentRegister();
            ALoc parentALoc = ALoc.getALoc(Reg.getInstance(), parentReg.getOffset(), parentReg.getNumBytes());
            KSet parentKSet = this.get(parentALoc);
            if (parentKSet.isBot()) {
                writeEntry(sb, aLoc, kSet);
            } else {
                sb.append(parentReg).append(" -> ").append(parentKSet).append("\n");
            }
        } else {
            writeEntry(sb, aLoc, kSet);
        }
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }
        if (!(obj instanceof AbsEnv other)) {
            return false;
        }
        return envMap.equals(other.envMap)
                && clobberState.equals(other.clobberState)
                && heapStateMap.equals(other.heapStateMap)
                && flagGuardMap.equals(other.flagGuardMap);
    }

    @Override
    public int hashCode() {
        return Objects.hash(envMap, clobberState, heapStateMap, flagGuardMap);
    }

    @Override
    public String toString() {
        StringBuilder stringBuilder = new StringBuilder();
        for (Entry<ALoc, KSet> entry : envMap) {
            ALoc aLoc = entry.getKey();
            KSet kSet = entry.getValue();
            if (aLoc.getRegion().isReg()) {
                writeRegEntry(stringBuilder, aLoc, kSet);
            } else {
                writeEntry(stringBuilder, aLoc, kSet);
            }
        }
        return stringBuilder.toString();
    }
}
