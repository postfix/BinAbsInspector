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
 * CRT Annex K {@code errno_t memcpy_s(void *dest, rsize_t destsz, const void *src, rsize_t count)}.
 */
public class MemcpySFunction extends ExternalFunctionBase {

    private static final long EINVAL_ERR = 22L;
    private static final long ERANGE_ERR = 34L;
    private static final Set<String> staticSymbols = Set.of("memcpy_s");

    public MemcpySFunction() {
        super(staticSymbols);
        addDefaultPointerParam("dest");
        addDefaultSizeTParam("destsz");
        addDefaultPointerParam("src");
        addDefaultSizeTParam("count");
        setReturnInt();
        setMetadata(ModelMetadata.builder("memcpy_s")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.WRITES_MEMORY)
                .modeledBufferApi(true)
                .summary("Bounds-checked CRT raw byte copy preserving embedded NULs")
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
        KSet countKSet = readParam(calleeFunc, 3, preEnv, runCtx, builder);

        ProvenanceSet argProv = dstPtrKSet.getProvenance()
                .union(destszKSet.getProvenance())
                .union(srcPtrKSet.getProvenance())
                .union(countKSet.getProvenance());
        long argTaints = dstPtrKSet.getTaints() | destszKSet.getTaints()
                | srcPtrKSet.getTaints() | countKSet.getTaints();

        long destsz = resolveMaxConcreteSize(destszKSet, StringUtils.MAX_LEN);
        long count = resolveMaxConcreteSize(countKSet, StringUtils.MAX_LEN);
        int retBits = retALoc != null ? retALoc.getLen() * 8 : 32;

        if (count == 0L && countKSet.isNormal()) {
            if (StrcpySFunction.isSingletonNull(dstPtrKSet)) {
                StrcpySFunction.writeErrReturn(outEnv, retALoc,
                        new KSet(retBits).insert(AbsVal.of(EINVAL_ERR)), argProv, argTaints, builder);
            } else {
                StrcpySFunction.writeErrReturn(outEnv, retALoc,
                        new KSet(retBits).insert(AbsVal.of(0L)), argProv, argTaints, builder);
            }
            return builder.build();
        }

        if (!dstPtrKSet.isNormal() || !destszKSet.isNormal() || !countKSet.isNormal()
                || destsz < 0L || count < 0L) {
            clobberUncertainWrite(outEnv, dstPtrKSet, argProv, context, runCtx, builder);
            StrcpySFunction.writeErrReturn(outEnv, retALoc, KSet.getTop(argProv), argProv, argTaints, builder);
            return builder.build();
        }

        if (StrcpySFunction.isSingletonNull(dstPtrKSet)) {
            StrcpySFunction.writeErrReturn(outEnv, retALoc,
                    new KSet(retBits).insert(AbsVal.of(EINVAL_ERR)), argProv, argTaints, builder);
            return builder.build();
        }

        if (count > destsz || destsz == 0L) {
            zeroBufferRange(outEnv, dstPtrKSet, (int) Math.max(1L, destsz), argProv, argTaints, builder);
            StrcpySFunction.writeErrReturn(outEnv, retALoc,
                    new KSet(retBits).insert(AbsVal.of(ERANGE_ERR)), argProv, argTaints, builder);
            return builder.build();
        }

        if (!srcPtrKSet.isNormal() || StrcpySFunction.isSingletonNull(srcPtrKSet)) {
            zeroBufferRange(outEnv, dstPtrKSet, (int) Math.max(1L, destsz), argProv, argTaints, builder);
            long errCode = StrcpySFunction.isSingletonNull(srcPtrKSet) ? EINVAL_ERR : ERANGE_ERR;
            KSet errRet = !srcPtrKSet.isNormal()
                    ? KSet.getTop(argProv)
                    : new KSet(retBits).insert(AbsVal.of(errCode));
            StrcpySFunction.writeErrReturn(outEnv, retALoc, errRet, argProv, argTaints, builder);
            return builder.build();
        }

        int copyBytes = (int) count;
        boolean dstMulti = !dstPtrKSet.isSingleton();
        boolean srcMulti = !srcPtrKSet.isSingleton();
        boolean weak = dstMulti || srcMulti;

        for (AbsVal srcPtr : srcPtrKSet) {
            if (srcPtr.isBigVal() || (srcPtr.getRegion().isGlobal() && srcPtr.getValue() == 0L)) {
                continue;
            }
            recordPointerAccessExtent(builder, outEnv, srcPtr, copyBytes, false, srcMulti);
            RawSnapshot snap = snapshotRawMemory(preEnv, srcPtr, copyBytes, runCtx, builder);
            for (AbsVal dstPtr : dstPtrKSet) {
                if (dstPtr.isBigVal() || (dstPtr.getRegion().isGlobal() && dstPtr.getValue() == 0L)) {
                    continue;
                }
                recordPointerAccessExtent(builder, outEnv, dstPtr, copyBytes, true, dstMulti);
                writeCopiedSegments(outEnv, dstPtr, snap, weak, argProv, argTaints, runCtx, builder);
            }
        }
        StrcpySFunction.writeErrReturn(outEnv, retALoc,
                new KSet(retBits).insert(AbsVal.of(0L)), argProv, argTaints, builder);
        return builder.build();
    }

    @Override
    public void invoke(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, Context context, Function calleeFunc) {
        invokeViaEvaluate(pcode, inOutEnv, tmpEnv, context, calleeFunc);
    }
}
