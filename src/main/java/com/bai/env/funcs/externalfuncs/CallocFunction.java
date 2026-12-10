package com.bai.env.funcs.externalfuncs;

import static com.bai.util.Utils.getAddress;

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
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import java.util.Set;

/**
 * {@code void *calloc(size_t nitems, size_t size)}.
 */
public class CallocFunction extends ExternalFunctionBase {

    private static final int MAX_ZERO_INIT_BYTES = 256;
    private static final Set<String> staticSymbols = Set.of("calloc");

    public CallocFunction() {
        super(staticSymbols);
        addDefaultSizeTParam("nitems");
        addDefaultSizeTParam("size");
        setReturnPointer();
        setMetadata(ModelMetadata.builder("calloc")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.ALLOCATES_HEAP)
                .summary("Allocates zero-initialized heap chunk of nitems * size bytes")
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
        if (retALoc == null) {
            return builder.build();
        }
        KSet nKSet = readParam(callFunc, 0, outEnv, runCtx, builder);
        KSet sizeKSet = readParam(callFunc, 1, outEnv, runCtx, builder);
        KSet allocSizeKSet = nKSet.mult(sizeKSet);

        long concreteSize = resolveMaxConcreteSize(allocSizeKSet, Heap.DEFAULT_SIZE);
        long heapSize = concreteSize >= 0L ? concreteSize : Heap.DEFAULT_SIZE;
        long knownSize = concreteSize >= 0L ? concreteSize : HeapDescriptor.UNKNOWN_SIZE;

        Address allocAddress = getAddress(pcode);
        Heap allocChunk = Heap.getHeap(allocAddress, context, heapSize, true);
        outEnv.setHeapStateMap(outEnv.getHeapStateMap().allocate(allocChunk, knownSize));
        if (knownSize > 0L) {
            int initLen = (int) Math.min(knownSize, MAX_ZERO_INIT_BYTES);
            KSet zeroByte = new KSet(8).insert(AbsVal.of(0L));
            for (int i = 0; i < initLen; i++) {
                writeALoc(outEnv, ALoc.getALoc(allocChunk, i, 1), zeroByte, true, builder);
            }
        }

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
}
