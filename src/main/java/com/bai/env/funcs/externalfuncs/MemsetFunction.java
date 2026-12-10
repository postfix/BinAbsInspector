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
 * {@code void *memset(void *s, int c, size_t n)}.
 * Performs raw byte fill over known bounds or conservative clobbering on uncertain length/target,
 * always returning {@code s}.
 */
public class MemsetFunction extends ExternalFunctionBase {

    private static final Set<String> staticSymbols = Set.of("memset");

    public MemsetFunction() {
        super(staticSymbols);
        addDefaultPointerParam("s");
        addDefaultIntParam("c");
        addDefaultSizeTParam("n");
        setReturnPointer();
        setMetadata(ModelMetadata.builder("memset")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.WRITES_MEMORY)
                .modeledBufferApi(true)
                .summary("Fills n bytes of memory at s with byte c and returns s")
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
        KSet valKSet = readParam(calleeFunc, 1, preEnv, runCtx, builder);
        KSet sizeKSet = readParam(calleeFunc, 2, preEnv, runCtx, builder);

        ProvenanceSet argProv = dstPtrKSet.getProvenance()
                .union(valKSet.getProvenance())
                .union(sizeKSet.getProvenance());
        long argTaints = dstPtrKSet.getTaints() | valKSet.getTaints() | sizeKSet.getTaints();
        long maxSize = resolveMaxConcreteSize(sizeKSet, StringUtils.MAX_LEN);

        if (!dstPtrKSet.isNormal() || !sizeKSet.isNormal() || maxSize < 0L) {
            clobberUncertainWrite(outEnv, dstPtrKSet, argProv, context, runCtx, builder);
            writeReturnDst(outEnv, retALoc, dstPtrKSet, argProv, argTaints, builder);
            return builder.build();
        }

        if (maxSize == 0L) {
            writeReturnDst(outEnv, retALoc, dstPtrKSet, argProv, argTaints, builder);
            return builder.build();
        }

        int count = (int) maxSize;
        boolean weak = !dstPtrKSet.isSingleton() || !valKSet.isSingleton();
        boolean concreteByte = valKSet.isNormal() && valKSet.isSingleton()
                && valKSet.iterator().next().getRegion().isGlobal()
                && !valKSet.iterator().next().isBigVal();
        int fillByte = concreteByte ? (int) (valKSet.iterator().next().getValue() & 0xFFL) : 0;

        for (AbsVal dstPtr : dstPtrKSet) {
            if (dstPtr.isBigVal() || (dstPtr.getRegion().isGlobal() && dstPtr.getValue() == 0L)) {
                continue;
            }
            recordPointerAccessExtent(builder, outEnv, dstPtr, count, true, !dstPtrKSet.isSingleton());
            if (concreteByte) {
                fillConstantBytes(outEnv, dstPtr, fillByte, count, weak, argProv, argTaints, builder);
            } else {
                KSet topFill = KSet.getTop(argProv);
                if (argTaints != 0L) {
                    topFill = topFill.setTaints(argTaints).addProvenance(argProv);
                }
                int offset = 0;
                while (offset < count) {
                    int chunk = Math.min(8, count - offset);
                    writeALoc(outEnv, ALoc.getALoc(dstPtr.getRegion(), dstPtr.getValue() + offset, chunk),
                            topFill, !weak, builder);
                    offset += chunk;
                }
            }
        }
        writeReturnDst(outEnv, retALoc, dstPtrKSet, argProv, argTaints, builder);
        return builder.build();
    }

    @Override
    public void invoke(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, Context context, Function calleeFunc) {
        invokeViaEvaluate(pcode, inOutEnv, tmpEnv, context, calleeFunc);
    }
}
