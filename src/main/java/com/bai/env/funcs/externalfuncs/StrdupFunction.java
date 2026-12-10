package com.bai.env.funcs.externalfuncs;

import static com.bai.util.Utils.getAddress;

import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.HeapStateMap.HeapDescriptor;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.env.region.Heap;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.util.GlobalState;
import com.bai.util.StringUtils;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * {@code char *strdup(const char *s)} and {@code char *_strdup(const char *s)}.
 * Allocates a new {@link Heap} chunk via {@link com.bai.env.HeapStateMap}, copies string bytes
 * and provenance, and returns {@code {HeapPtr, 0}}.
 */
public class StrdupFunction extends ExternalFunctionBase {

    private static final int MAX_STRDUP_BYTES = StringUtils.MAX_LEN;
    private static final Set<String> staticSymbols = Set.of("strdup", "_strdup");

    public StrdupFunction() {
        super(staticSymbols);
        addDefaultPointerParam("s");
        setReturnPointer();
        setMetadata(ModelMetadata.builder("strdup")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.ALLOCATES_HEAP)
                .modeledBufferApi(true)
                .summary("Duplicates NUL-terminated string into newly allocated heap chunk returning {HeapPtr, 0}")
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
        KSet srcPtrKSet = readParam(callFunc, 0, outEnv, runCtx, builder);
        Address allocAddress = getAddress(pcode);

        if (!srcPtrKSet.isNormal()) {
            Heap allocChunk = Heap.getHeap(allocAddress, context, Heap.DEFAULT_SIZE, true);
            outEnv.setHeapStateMap(outEnv.getHeapStateMap().allocate(allocChunk, HeapDescriptor.UNKNOWN_SIZE));
            writeALoc(outEnv, ALoc.getALoc(allocChunk, 0L, 1),
                    KSet.getTop(srcPtrKSet.getProvenance()), true, builder);
            KSet retKSet = new KSet(retALoc.getLen() * 8)
                    .insert(AbsVal.of(allocChunk, 0L))
                    .insert(AbsVal.of(0L));
            writeALoc(outEnv, retALoc, retKSet, true, builder);
            return builder.build();
        }

        long maxKnownAllocSize = -1L;
        List<KSet> mergedBytes = new ArrayList<>();
        boolean uncertainContent = false;
        ProvenanceSet extraProv = srcPtrKSet.getProvenance();
        boolean multi = !srcPtrKSet.isSingleton();

        for (AbsVal srcPtr : srcPtrKSet) {
            if (srcPtr.isBigVal()) {
                uncertainContent = true;
                continue;
            }
            if (srcPtr.getRegion().isGlobal() && srcPtr.getValue() == 0L) {
                recordPointerAccessExtent(builder, outEnv, srcPtr, 1, false, multi);
                continue;
            }
            List<KSet> sampled = readNullTerminatedBytes(outEnv, srcPtr);
            if (sampled == null) {
                uncertainContent = true;
                recordPointerAccessExtent(builder, outEnv, srcPtr, 1, false, multi);
                KSet probe = outEnv.get(ALoc.getALoc(srcPtr.getRegion(), srcPtr.getValue(), 1));
                extraProv = extraProv.union(probe.getProvenance());
            } else {
                recordPointerAccessExtent(builder, outEnv, srcPtr, sampled.size(), false, multi);
                if (sampled.size() > maxKnownAllocSize) {
                    maxKnownAllocSize = sampled.size();
                }
                for (int i = 0; i < sampled.size(); i++) {
                    KSet b = sampled.get(i).addProvenance(srcPtrKSet.getProvenance());
                    if (i >= mergedBytes.size()) {
                        mergedBytes.add(b);
                    } else {
                        KSet joined = mergedBytes.get(i).join(b);
                        if (joined != null) {
                            mergedBytes.set(i, joined);
                        }
                    }
                }
            }
        }

        long heapSize = (!uncertainContent && maxKnownAllocSize > 0L) ? maxKnownAllocSize : Heap.DEFAULT_SIZE;
        long knownSize = (!uncertainContent && maxKnownAllocSize > 0L)
                ? maxKnownAllocSize
                : HeapDescriptor.UNKNOWN_SIZE;

        Heap allocChunk = Heap.getHeap(allocAddress, context, heapSize, true);
        outEnv.setHeapStateMap(outEnv.getHeapStateMap().allocate(allocChunk, knownSize));
        recordPointerAccessExtent(builder, outEnv, AbsVal.of(allocChunk, 0L),
                knownSize > 0L ? (int) knownSize : 1, true, false);

        if (uncertainContent || mergedBytes.isEmpty()) {
            writeALoc(outEnv, ALoc.getALoc(allocChunk, 0L, 1), KSet.getTop(extraProv), true, builder);
        } else {
            for (int i = 0; i < mergedBytes.size(); i++) {
                writeALoc(outEnv, ALoc.getALoc(allocChunk, i, 1), mergedBytes.get(i), true, builder);
            }
        }

        KSet retKSet = new KSet(retALoc.getLen() * 8)
                .insert(AbsVal.of(allocChunk, 0L))
                .insert(AbsVal.of(0L));
        writeALoc(outEnv, retALoc, retKSet, true, builder);
        return builder.build();
    }

    private static List<KSet> readNullTerminatedBytes(AbsEnv env, AbsVal srcPtr) {
        List<KSet> bytes = new ArrayList<>();
        for (int i = 0; i < MAX_STRDUP_BYTES; i++) {
            ALoc byteLoc = ALoc.getALoc(srcPtr.getRegion(), srcPtr.getValue() + i, 1);
            KSet byteKSet = env.get(byteLoc);
            if (!byteKSet.isNormal() || !byteKSet.isSingleton()) {
                if (i == 0 && byteLoc.isGlobalReadable() && GlobalState.flatAPI != null) {
                    String roStr = StringUtils.getStringFromProgramData(
                            GlobalState.flatAPI.toAddr(srcPtr.getValue()));
                    if (roStr != null) {
                        byte[] raw = roStr.getBytes(StandardCharsets.UTF_8);
                        int limit = Math.min(raw.length, MAX_STRDUP_BYTES - 1);
                        for (int j = 0; j < limit; j++) {
                            bytes.add(new KSet(8).insert(AbsVal.of(raw[j] & 0xFFL)));
                        }
                        bytes.add(new KSet(8).insert(AbsVal.of(0L)));
                        return bytes;
                    }
                }
                return null;
            }
            long val = byteKSet.iterator().next().getValue() & 0xFFL;
            bytes.add(byteKSet);
            if (val == 0L) {
                return bytes;
            }
        }
        return null;
    }

    @Override
    public void invoke(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, Context context, Function callFunc) {
        invokeViaEvaluate(pcode, inOutEnv, tmpEnv, context, callFunc);
    }
}
