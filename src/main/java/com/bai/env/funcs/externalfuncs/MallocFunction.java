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
 * {@code void *malloc(size_t size)}, {@code void *xmalloc(size_t size)}, {@code operator new},
 * {@code operator new[]}.
 */
public class MallocFunction extends ExternalFunctionBase {

    private static final Set<String> staticSymbols = Set.of("malloc", "operator.new", "operator.new[]", "xmalloc");

    public MallocFunction() {
        super(staticSymbols);
        addDefaultSizeTParam("size");
        setReturnPointer();
        setMetadata(ModelMetadata.builder("malloc")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.ALLOCATES_HEAP)
                .summary("Allocates heap chunk of size bytes and records HeapStateMap entry")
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
        KSet allocSizeKSet = readParam(callFunc, 0, outEnv, runCtx, builder);
        long concreteSize = resolveMaxConcreteSize(allocSizeKSet, Heap.DEFAULT_SIZE);
        long heapSize = concreteSize >= 0L ? concreteSize : Heap.DEFAULT_SIZE;
        long knownSize = concreteSize >= 0L ? concreteSize : HeapDescriptor.UNKNOWN_SIZE;

        Address allocAddress = getAddress(pcode);
        Heap allocChunk = Heap.getHeap(allocAddress, context, heapSize, true);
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
}
