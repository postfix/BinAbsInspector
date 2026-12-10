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
 * CRT Annex K {@code errno_t strcpy_s(char *dest, rsize_t destsz, const char *src)}.
 */
public class StrcpySFunction extends ExternalFunctionBase {

    private static final long EINVAL_ERR = 22L;
    private static final long ERANGE_ERR = 34L;
    private static final Set<String> staticSymbols = Set.of("strcpy_s");

    public StrcpySFunction() {
        super(staticSymbols);
        addDefaultPointerParam("dest");
        addDefaultSizeTParam("destsz");
        addDefaultPointerParam("src");
        setReturnInt();
        setMetadata(ModelMetadata.builder("strcpy_s")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.WRITES_MEMORY)
                .modeledBufferApi(true)
                .summary("Bounds-checked CRT string copy returning 0 on success or non-zero errno_t")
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
        KSet destszKSet = readParam(calleeFunc, 1, preEnv, runCtx, builder);
        KSet srcPtrKSet = readParam(calleeFunc, 2, preEnv, runCtx, builder);

        ProvenanceSet argProv = dstPtrKSet.getProvenance()
                .union(destszKSet.getProvenance())
                .union(srcPtrKSet.getProvenance());
        long argTaints = dstPtrKSet.getTaints() | destszKSet.getTaints() | srcPtrKSet.getTaints();
        long destsz = resolveMaxConcreteSize(destszKSet, StringUtils.MAX_LEN);

        if (!dstPtrKSet.isNormal() || !destszKSet.isNormal() || !srcPtrKSet.isNormal() || destsz < 0L) {
            clobberUncertainWrite(outEnv, dstPtrKSet, argProv, context, runCtx, builder);
            writeErrReturn(outEnv, retALoc, KSet.getTop(argProv), argProv, argTaints, builder);
            return builder.build();
        }

        if (destsz == 0L || isSingletonNull(dstPtrKSet) || isSingletonNull(srcPtrKSet)) {
            if (destsz > 0L && !isSingletonNull(dstPtrKSet)) {
                zeroBufferRange(outEnv, dstPtrKSet, 1, argProv, argTaints, builder);
            }
            writeErrReturn(outEnv, retALoc, new KSet(32).insert(AbsVal.of(EINVAL_ERR)),
                    argProv, argTaints, builder);
            return builder.build();
        }

        int maxCopy = (int) destsz;
        int retBits = retALoc != null ? retALoc.getLen() * 8 : 32;
        KSet retKSet = new KSet(retBits);
        boolean weak = !dstPtrKSet.isSingleton() || !srcPtrKSet.isSingleton();

        for (AbsVal srcPtr : srcPtrKSet) {
            if (srcPtr.isBigVal() || (srcPtr.getRegion().isGlobal() && srcPtr.getValue() == 0L)) {
                retKSet = retKSet.insert(AbsVal.of(EINVAL_ERR));
                continue;
            }
            StringSnapshot snap = snapshotNullTerminated(preEnv, srcPtr, maxCopy, runCtx, builder);
            int readExtentLen = Math.max(1, snap.bytesWithNul());
            recordPointerAccessExtent(builder, outEnv, srcPtr, readExtentLen, false, !srcPtrKSet.isSingleton());

            if (snap.nullFound()) {
                List<CopiedSegment> segs = new ArrayList<>(snap.bytesWithNul());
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
                    recordPointerAccessExtent(builder, outEnv, dstPtr, snap.bytesWithNul(), true,
                            !dstPtrKSet.isSingleton());
                    writeCopiedSegments(outEnv, dstPtr, rawSnap, weak, argProv, argTaints, runCtx, builder);
                }
                retKSet = retKSet.insert(AbsVal.of(0L));
            } else if (snap.allConcrete()) {
                // Source string has >= destsz non-NUL bytes: constraint failure -> zero dst[0] and return ERANGE.
                zeroBufferRange(outEnv, dstPtrKSet, 1, argProv, argTaints, builder);
                retKSet = retKSet.insert(AbsVal.of(ERANGE_ERR));
            } else {
                for (AbsVal dstPtr : dstPtrKSet) {
                    if (dstPtr.isBigVal() || (dstPtr.getRegion().isGlobal() && dstPtr.getValue() == 0L)) {
                        continue;
                    }
                    recordPointerAccessExtent(builder, outEnv, dstPtr, maxCopy, true, !dstPtrKSet.isSingleton());
                    writeALoc(outEnv, ALoc.getALoc(dstPtr.getRegion(), dstPtr.getValue(), maxCopy),
                            KSet.getTop(argProv.union(snap.provenance())), !weak, builder);
                }
                retKSet = retKSet.insert(AbsVal.of(0L)).insert(AbsVal.of(ERANGE_ERR));
            }
        }

        if (retKSet.isBot()) {
            retKSet = KSet.getTop(argProv);
        }
        writeErrReturn(outEnv, retALoc, retKSet, argProv, argTaints, builder);
        return builder.build();
    }

    @Override
    public void invoke(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, Context context, Function calleeFunc) {
        invokeViaEvaluate(pcode, inOutEnv, tmpEnv, context, calleeFunc);
    }

    protected static boolean isSingletonNull(KSet kSet) {
        if (kSet == null || !kSet.isNormal() || !kSet.isSingleton()) {
            return false;
        }
        AbsVal v = kSet.iterator().next();
        return v.getRegion().isGlobal() && !v.isBigVal() && v.getValue() == 0L;
    }

    protected static void writeErrReturn(
            AbsEnv outEnv,
            ALoc retALoc,
            KSet errVal,
            ProvenanceSet prov,
            long taints,
            ModelTransferResult.Builder builder) {
        if (retALoc == null) {
            return;
        }
        KSet val = errVal;
        if (!val.isTop()) {
            val = val.withProvenance(prov);
            if (taints != 0L) {
                val = val.setTaints(val.getTaints() | taints);
            }
        } else if (taints != 0L) {
            val = val.setTaints(taints).addProvenance(prov);
        }
        writeALoc(outEnv, retALoc, val, true, builder);
    }
}
