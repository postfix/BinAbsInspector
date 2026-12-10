package com.bai.env.funcs.externalfuncs;

import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.HeapStateMap.HeapDescriptor;
import com.bai.env.KSet;
import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.env.region.Heap;
import com.bai.solver.ReadOnlyRunContext;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import java.util.Set;

/**
 * {@code size_t malloc_usable_size(void *ptr)} and {@code size_t _msize(void *ptr)}.
 */
public class MallocUsableSizeFunction extends ExternalFunctionBase {

    private static final Set<String> staticSymbols = Set.of("malloc_usable_size", "_msize");

    public MallocUsableSizeFunction() {
        super(staticSymbols);
        addDefaultPointerParam("ptr");
        setReturnSizeT();
        setMetadata(ModelMetadata.builder("malloc_usable_size")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.READS_MEMORY)
                .summary("Returns known allocated heap chunk size from HeapStateMap or TOP")
                .build());
    }

    public static Set<String> getStaticSymbols() {
        return staticSymbols;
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
        if (retALoc == null) {
            return builder.build();
        }
        KSet argKSet = readParam(callFunc, 0, outEnv, runCtx, builder);
        KSet resKSet = resolveHeapSizeKSet(outEnv, argKSet, retALoc.getLen() * 8);
        writeALoc(outEnv, retALoc, resKSet, true, builder);
        return builder.build();
    }

    /**
     * Resolves concrete allocation size from {@link com.bai.env.HeapStateMap} or legacy {@link Heap} size metadata.
     */
    public static KSet resolveHeapSizeKSet(AbsEnv env, KSet ptrKSet, int retBits) {
        if (ptrKSet == null || !ptrKSet.isNormal()) {
            return KSet.getTop(ptrKSet != null ? ptrKSet.getProvenance() : null);
        }
        KSet resKSet = new KSet(retBits);
        for (AbsVal ptr : ptrKSet) {
            if (!(ptr.getRegion() instanceof Heap chunk)) {
                return KSet.getTop();
            }
            HeapDescriptor desc = env.getHeapStateMap().get(chunk);
            if (desc != null && desc.hasKnownSize()) {
                resKSet = resKSet.insert(AbsVal.of(desc.knownSize()));
            } else if (desc == null && chunk.getSize() != Heap.DEFAULT_SIZE && chunk.getSize() >= 0L) {
                resKSet = resKSet.insert(AbsVal.of(chunk.getSize()));
            } else {
                return KSet.getTop();
            }
        }
        return resKSet.isBot() ? KSet.getTop() : resKSet;
    }

    @Override
    public void invoke(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, Context context, Function callFunc) {
        invokeViaEvaluate(pcode, inOutEnv, tmpEnv, context, callFunc);
    }
}
