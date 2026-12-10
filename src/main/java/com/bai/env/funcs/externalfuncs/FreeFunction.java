package com.bai.env.funcs.externalfuncs;

import static com.bai.util.Utils.getAddress;

import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.HeapStateMap;
import com.bai.env.HeapStateMap.HeapDescriptor;
import com.bai.env.HeapStateMap.LifetimeState;
import com.bai.env.KSet;
import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.env.region.Heap;
import com.bai.env.region.Heap.HeapRegionId;
import com.bai.solver.ReadOnlyRunContext;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import java.util.LinkedHashSet;
import java.util.Set;
import org.javimmutable.collections.JImmutableMap.Entry;
import org.javimmutable.collections.JImmutableSet;

/**
 * {@code void free(void *ptr)}, {@code operator delete}, {@code operator delete[]}.
 * Enforces §6.3 rules: {@code free(NULL)} is a no-op, a single non-null {@link Heap} target in
 * {@code {HeapPtr, 0}} transitions to {@code FREED} and strips heap entries without storing
 * {@code VALUE_BOT}, and multiple/uncertain targets transition to {@code MAY_BE_FREED}.
 */
public class FreeFunction extends ExternalFunctionBase {

    private static final Set<String> staticSymbols = Set.of("free", "operator.delete", "operator.delete[]");

    public FreeFunction() {
        super(staticSymbols);
        addDefaultPointerParam("ptr");
        setReturnVoid();
        setMetadata(ModelMetadata.builder("free")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.FREES_HEAP)
                .summary("Frees heap pointer targets in HeapStateMap without storing VALUE_BOT")
                .build());
    }

    public static Set<String> getStaticSymbols() {
        return staticSymbols;
    }

    /**
     * Marks all currently {@code ALLOCATED} heap entries in {@code hsm} as {@code MAY_BE_FREED}.
     */
    static HeapStateMap markAllAllocatedMayBeFreed(HeapStateMap hsm, Address freeSiteAddress) {
        HeapStateMap next = hsm;
        for (HeapRegionId id : hsm.keySet()) {
            HeapDescriptor desc = hsm.get(id);
            if (desc != null && desc.isAllocated()) {
                HeapDescriptor joined = desc.join(
                        new HeapDescriptor(LifetimeState.FREED, desc.knownSize(), freeSiteAddress));
                next = next.put(id, joined);
            }
        }
        return next;
    }

    @Override
    public ModelTransferResult evaluate(
            PcodeOp pcode,
            AbsEnv preEnv,
            AbsEnv tmpEnv,
            Context context,
            Function callFunc,
            ReadOnlyRunContext runCtx) {
        AbsEnv outEnv = new AbsEnv(preEnv);
        ModelTransferResult.Builder builder = ModelTransferResult.builder(outEnv);

        KSet argKSet = readParam(callFunc, 0, outEnv, runCtx, builder);
        Address freeSiteAddress = getAddress(pcode);
        freePointerKSet(outEnv, argKSet, freeSiteAddress, isStrictMode(runCtx), builder);
        return builder.build();
    }

    /**
     * Shared free-semantics helper usable by {@code free}, {@code HeapFree}, {@code VirtualFree}, etc.
     */
    public void freePointerKSet(
            AbsEnv outEnv,
            KSet argKSet,
            Address freeSiteAddress,
            boolean strictMode,
            ModelTransferResult.Builder builder) {
        if (argKSet == null || argKSet.isBot() || argKSet.isUninitialized()) {
            return;
        }
        if (!argKSet.isNormal()) {
            if (argKSet.isTop()) {
                outEnv.setHeapStateMap(markAllAllocatedMayBeFreed(outEnv.getHeapStateMap(), freeSiteAddress));
            }
            return;
        }

        Set<Heap> heapTargets = new LinkedHashSet<>();
        boolean hasNonNullNonHeap = false;
        boolean multi = !argKSet.isSingleton();
        for (AbsVal ptr : argKSet) {
            if (ptr.isBigVal()) {
                continue;
            }
            if (ptr.getRegion() instanceof Heap heap) {
                heapTargets.add(heap);
                recordPointerAccessExtent(builder, outEnv, ptr, 1, true, multi);
            } else if (!(ptr.getRegion().isGlobal() && ptr.getValue() == 0L)) {
                hasNonNullNonHeap = true;
                recordPointerAccessExtent(builder, outEnv, ptr, 1, true, multi);
            }
        }

        // free(NULL) is a defined C no-op
        if (heapTargets.isEmpty()) {
            return;
        }

        HeapStateMap hsm = outEnv.getHeapStateMap();
        if (heapTargets.size() == 1 && !hasNonNullNonHeap) {
            Heap single = heapTargets.iterator().next();
            hsm = hsm.markFreed(single, freeSiteAddress);
            outEnv.setHeapStateMap(hsm);
            outEnv.stripRegion(single);
        } else {
            for (Heap heap : heapTargets) {
                HeapDescriptor existing = hsm.get(heap);
                long known = existing != null ? existing.knownSize() : HeapDescriptor.UNKNOWN_SIZE;
                HeapDescriptor base = existing != null
                        ? existing
                        : new HeapDescriptor(LifetimeState.ALLOCATED, known, null);
                HeapDescriptor joined = base.join(new HeapDescriptor(LifetimeState.FREED, known, freeSiteAddress));
                hsm = hsm.put(heap, joined);
            }
            outEnv.setHeapStateMap(hsm);
        }

        if (!strictMode) {
            for (Entry<ALoc, KSet> entry : outEnv.getEnvMap()) {
                KSet oldKSet = entry.getValue();
                if (!oldKSet.isNormal()) {
                    continue;
                }
                JImmutableSet<AbsVal> intersection = oldKSet.getInnerSet().intersection(argKSet.getInnerSet());
                if (intersection.isEmpty()) {
                    continue;
                }
                KSet newKSet = new KSet(oldKSet);
                boolean modified = false;
                for (AbsVal oldAbsVal : intersection) {
                    if (oldAbsVal.getRegion() instanceof Heap oldHeap) {
                        Heap invalidHeap = oldHeap.toInvalid(freeSiteAddress);
                        newKSet = newKSet.remove(oldAbsVal).insert(AbsVal.of(invalidHeap, oldAbsVal.getValue()));
                        modified = true;
                    }
                }
                if (modified) {
                    writeALoc(outEnv, entry.getKey(), newKSet, true, builder);
                }
            }
        }
    }

    @Override
    public void invoke(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, Context context, Function callFunc) {
        invokeViaEvaluate(pcode, inOutEnv, tmpEnv, context, callFunc);
    }
}
