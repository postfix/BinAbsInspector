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
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * {@code char *strcpy(char *dest, const char *src)}.
 */
public class StrcpyFunction extends ExternalFunctionBase {

    private static final Set<String> staticSymbols = Set.of("strcpy");

    public StrcpyFunction() {
        super(staticSymbols);
        addDefaultPointerParam("dst");
        addDefaultPointerParam("src");
        setReturnPointer();
        setMetadata(ModelMetadata.builder("strcpy")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.WRITES_MEMORY)
                .modeledBufferApi(true)
                .summary("Copies NUL-terminated string from src to dest returning dest")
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

        ProvenanceSet argProv = dstPtrKSet.getProvenance().union(srcPtrKSet.getProvenance());
        long argTaints = dstPtrKSet.getTaints() | srcPtrKSet.getTaints();

        if (!dstPtrKSet.isNormal() || !srcPtrKSet.isNormal()) {
            clobberUncertainWrite(outEnv, dstPtrKSet, argProv, context, runCtx, builder);
            writeReturnDst(outEnv, retALoc, dstPtrKSet, argProv, argTaints, builder);
            return builder.build();
        }

        boolean srcMulti = !srcPtrKSet.isSingleton();
        boolean dstMulti = !dstPtrKSet.isSingleton();
        boolean weak = srcMulti || dstMulti;

        for (AbsVal srcPtr : srcPtrKSet) {
            if (srcPtr.isBigVal() || (srcPtr.getRegion().isGlobal() && srcPtr.getValue() == 0L)) {
                continue;
            }
            StringSnapshot snap = snapshotNullTerminated(
                    preEnv, srcPtr, StringUtils.MAX_LEN, runCtx, builder);
            int readLen = Math.max(1, snap.bytesWithNul());
            recordPointerAccessExtent(builder, outEnv, srcPtr, readLen, false, srcMulti);

            if (!snap.nullFound() && !snap.allConcrete()) {
                clobberUncertainWrite(outEnv, dstPtrKSet, argProv.union(snap.provenance()),
                        context, runCtx, builder);
                continue;
            }

            List<CopiedSegment> segs = new ArrayList<>(snap.bytesWithNul() + 1);
            for (int i = 0; i < snap.bytesWithoutNul().size(); i++) {
                segs.add(new CopiedSegment(i, 1, snap.bytesWithoutNul().get(i)));
            }
            segs.add(new CopiedSegment(snap.bytesWithoutNul().size(), 1, new KSet(8).insert(AbsVal.of(0L))));
            RawSnapshot rawSnap = new RawSnapshot(
                    segs, snap.provenance(), snap.taints(), snap.allConcrete());

            for (AbsVal dstPtr : dstPtrKSet) {
                if (dstPtr.isBigVal() || (dstPtr.getRegion().isGlobal() && dstPtr.getValue() == 0L)) {
                    continue;
                }
                recordPointerAccessExtent(builder, outEnv, dstPtr, segs.size(), true, dstMulti);
                writeCopiedSegments(outEnv, dstPtr, rawSnap, weak, argProv, argTaints, runCtx, builder);
            }
        }
        writeReturnDst(outEnv, retALoc, dstPtrKSet, argProv, argTaints, builder);
        return builder.build();
    }
}
