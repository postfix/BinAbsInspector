package com.bai.env.funcs.externalfuncs;

import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.util.StringUtils;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import java.util.Set;

/**
 * {@code char *strncpy(char *dest, const char *src, size_t n)}.
 */
public class StrncpyFunction extends ExternalFunctionBase {

    private static final Set<String> staticSymbols = Set.of("strncpy");

    public StrncpyFunction() {
        super(staticSymbols);
        addDefaultPointerParam("dst");
        addDefaultPointerParam("src");
        addDefaultSizeTParam("n");
        setReturnPointer();
        setMetadata(ModelMetadata.builder("strncpy")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.WRITES_MEMORY)
                .modeledBufferApi(true)
                .summary("Bounded string copy up to n bytes returning dest")
                .build());
    }

    @Override
    public ModelTransferResult evaluate(
            PcodeOp pcode,
            AbsEnv preEnv,
            AbsEnv tmpEnv,
            Context context,
            Function calleeFunc,
            ReadOnlyRunContext runCtx) {
        AbsEnv outEnv = new AbsEnv(preEnv);
        ModelTransferResult.Builder builder = ModelTransferResult.builder(outEnv);

        ALoc retALoc = getModelReturnALoc(calleeFunc, false, runCtx);
        KSet dstPtrKSet = readParam(calleeFunc, 0, preEnv, runCtx, builder);
        KSet srcPtrKSet = readParam(calleeFunc, 1, preEnv, runCtx, builder);
        KSet sizeKSet = readParam(calleeFunc, 2, preEnv, runCtx, builder);

        ProvenanceSet argProv = dstPtrKSet.getProvenance()
                .union(srcPtrKSet.getProvenance())
                .union(sizeKSet.getProvenance());
        long argTaints = dstPtrKSet.getTaints() | srcPtrKSet.getTaints() | sizeKSet.getTaints();
        long size = resolveMaxConcreteSize(sizeKSet, StringUtils.MAX_LEN);

        if (!dstPtrKSet.isNormal() || !sizeKSet.isNormal() || size < 0L) {
            clobberUncertainWrite(outEnv, dstPtrKSet, argProv, context, runCtx, builder);
            writeReturnDst(outEnv, retALoc, dstPtrKSet, argProv, argTaints, builder);
            return builder.build();
        }

        if (size == 0L) {
            writeReturnDst(outEnv, retALoc, dstPtrKSet, argProv, argTaints, builder);
            return builder.build();
        }

        int copyLimit = (int) size;
        boolean dstMulti = !dstPtrKSet.isSingleton();
        if (!srcPtrKSet.isNormal()) {
            clobberUncertainWrite(outEnv, dstPtrKSet, argProv, context, runCtx, builder);
            writeReturnDst(outEnv, retALoc, dstPtrKSet, argProv, argTaints, builder);
            return builder.build();
        }

        boolean srcMulti = !srcPtrKSet.isSingleton();
        for (AbsVal srcPtr : srcPtrKSet) {
            if (srcPtr.isBigVal() || (srcPtr.getRegion().isGlobal() && srcPtr.getValue() == 0L)) {
                continue;
            }
            StringSnapshot snap = snapshotNullTerminated(preEnv, srcPtr, copyLimit, runCtx, builder);
            recordPointerAccessExtent(builder, outEnv, srcPtr, Math.max(1, snap.bytesWithNul()),
                    false, srcMulti);
            ProvenanceSet combinedProv = argProv.union(snap.provenance());
            long combinedTaints = argTaints | snap.taints();
            for (AbsVal dstPtr : dstPtrKSet) {
                if (dstPtr.isBigVal() || (dstPtr.getRegion().isGlobal() && dstPtr.getValue() == 0L)) {
                    continue;
                }
                recordPointerAccessExtent(builder, outEnv, dstPtr, copyLimit, true, dstMulti);
                boolean copied = StringUtils.copyString(dstPtr, srcPtr, outEnv, copyLimit);
                if (!copied) {
                    writeALoc(outEnv, ALoc.getALoc(dstPtr.getRegion(), dstPtr.getValue(), 1),
                            KSet.getTop(combinedProv).setTaints(combinedTaints).addProvenance(combinedProv),
                            !(dstMulti || srcMulti), builder);
                }
            }
        }
        writeReturnDst(outEnv, retALoc, dstPtrKSet, argProv, argTaints, builder);
        return builder.build();
    }
}
