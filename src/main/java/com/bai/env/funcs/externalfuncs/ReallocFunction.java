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
import com.bai.solver.ReadOnlyRunContext;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import java.util.LinkedHashSet;
import java.util.Set;
import org.javimmutable.collections.JImmutableMap.Entry;
import org.javimmutable.collections.JImmutableSet;

/**
 * {@code void *realloc(void *ptr, size_t size)}.
 */
public class ReallocFunction extends ExternalFunctionBase {

    private static final Set<String> staticSymbols = Set.of("realloc");

    public ReallocFunction() {
        super(staticSymbols);
        addDefaultPointerParam("ptr");
        addDefaultSizeTParam("size");
        setReturnPointer();
        setMetadata(ModelMetadata.builder("realloc")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.ALLOCATES_HEAP)
                .summary("Reallocates ptr to size bytes, updating HeapStateMap for old and new chunks")
                .build());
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

        ALoc retALoc = getModelReturnALoc(callFunc, false, runCtx);
        KSet ptrKSet = readParam(callFunc, 0, outEnv, runCtx, builder);
        KSet sizeKSet = readParam(callFunc, 1, outEnv, runCtx, builder);
        Address callAddress = getAddress(pcode);

        if (!ptrKSet.isNormal()) {
            if (ptrKSet.isTop()) {
                outEnv.setHeapStateMap(FreeFunction.markAllAllocatedMayBeFreed(
                        outEnv.getHeapStateMap(), callAddress));
            }
        } else {
            releaseOldTargets(outEnv, ptrKSet, callAddress, isStrictMode(runCtx), builder);
        }

        if (retALoc == null) {
            return builder.build();
        }

        long concreteSize = resolveMaxConcreteSize(sizeKSet, Heap.DEFAULT_SIZE);
        if (concreteSize == 0L) {
            KSet nullRet = new KSet(retALoc.getLen() * 8).insert(AbsVal.of(0L));
            writeALoc(outEnv, retALoc, nullRet, true, builder);
            return builder.build();
        }

        long heapSize = concreteSize > 0L ? concreteSize : Heap.DEFAULT_SIZE;
        long knownSize = concreteSize > 0L ? concreteSize : HeapDescriptor.UNKNOWN_SIZE;
        Heap allocChunk = Heap.getHeap(callAddress, context, heapSize, true);
        outEnv.setHeapStateMap(outEnv.getHeapStateMap().allocate(allocChunk, knownSize));

        KSet resKSet = new KSet(retALoc.getLen() * 8)
                .insert(AbsVal.of(allocChunk, 0L));
        if (isStrictMode(runCtx)) {
            resKSet = resKSet.insert(AbsVal.of(0L));
        }
        writeALoc(outEnv, retALoc, resKSet, true, builder);
        return builder.build();
    }

    @Override
    public void invoke(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, Context context, Function callFunc) {
        invokeViaEvaluate(pcode, inOutEnv, tmpEnv, context, callFunc);
    }

    private void releaseOldTargets(
            AbsEnv outEnv,
            KSet ptrKSet,
            Address freeSiteAddress,
            boolean strictMode,
            ModelTransferResult.Builder builder) {
        Set<Heap> heapTargets = new LinkedHashSet<>();
        boolean hasNonNullNonHeap = false;
        for (AbsVal ptr : ptrKSet) {
            if (ptr.getRegion() instanceof Heap heap) {
                heapTargets.add(heap);
            } else if (!(ptr.getRegion().isGlobal() && ptr.getValue() == 0L)) {
                hasNonNullNonHeap = true;
            }
        }
        if (heapTargets.isEmpty()) {
            return;
        }
        HeapStateMap hsm = outEnv.getHeapStateMap();
        if (heapTargets.size() == 1 && !hasNonNullNonHeap) {
            Heap single = heapTargets.iterator().next();
            hsm = hsm.markFreed(single, freeSiteAddress);
            outEnv.setHeapStateMap(hsm);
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
                JImmutableSet<AbsVal> intersection = oldKSet.getInnerSet().intersection(ptrKSet.getInnerSet());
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
}
