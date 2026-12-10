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
import com.bai.util.Utils;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import java.util.Set;

/**
 * {@code char *strcat(char *dest, const char *src)} and
 * {@code char *strncat(char *dest, const char *src, size_t n)}.
 */
public class StrcatFunction extends ExternalFunctionBase {

    private static final Set<String> staticSymbols = Set.of("strcat");
    private static final Set<String> STRNCAT_SYMBOLS = Set.of("strncat");

    private final boolean bounded;

    public StrcatFunction() {
        this(staticSymbols, false);
    }

    private StrcatFunction(Set<String> symbols, boolean bounded) {
        super(symbols);
        this.bounded = bounded;
        addDefaultPointerParam("dest");
        addDefaultPointerParam("src");
        if (bounded) {
            addDefaultSizeTParam("n");
        }
        setReturnPointer();
        String canonical = bounded ? "strncat" : "strcat";
        setMetadata(ModelMetadata.builder(canonical)
                .aliases(symbols)
                .memoryEffectClass(MemoryEffectClass.WRITES_MEMORY)
                .modeledBufferApi(true)
                .summary(bounded
                        ? "Appends up to n bytes from src onto dest returning dest"
                        : "Appends NUL-terminated src onto dest returning dest")
                .build());
    }

    /**
     * Creates a separate 3-parameter {@code strncat(dest, src, size_t n)} model instance.
     */
    public static StrcatFunction createStrncat() {
        return new StrcatFunction(STRNCAT_SYMBOLS, true);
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
        KSet dstPtrKSet = readParam(callFunc, 0, preEnv, runCtx, builder);
        KSet srcPtrKSet = readParam(callFunc, 1, preEnv, runCtx, builder);
        KSet sizeKSet = bounded ? readParam(callFunc, 2, preEnv, runCtx, builder) : null;

        long maxAppend = bounded
                ? resolveMaxConcreteSize(sizeKSet, StringUtils.MAX_LEN)
                : StringUtils.MAX_LEN;
        long srcTaints = Utils.computePtrTaints(srcPtrKSet, preEnv);
        ProvenanceSet srcProv = srcPtrKSet.getProvenance();

        if (srcPtrKSet.isNormal()) {
            int scanLimit = maxAppend > 0L ? (int) maxAppend : 1;
            for (AbsVal srcPtr : srcPtrKSet) {
                if (srcPtr.isBigVal() || (srcPtr.getRegion().isGlobal() && srcPtr.getValue() == 0L)) {
                    continue;
                }
                StringSnapshot snap = snapshotNullTerminated(preEnv, srcPtr, scanLimit, runCtx, builder);
                srcProv = srcProv.union(snap.provenance());
                srcTaints |= snap.taints();
                recordPointerAccessExtent(builder, outEnv, srcPtr, Math.max(1, snap.bytesWithNul()),
                        false, !srcPtrKSet.isSingleton());
            }
        }
        if (sizeKSet != null) {
            srcProv = srcProv.union(sizeKSet.getProvenance());
            srcTaints |= sizeKSet.getTaints();
        }

        if (bounded && sizeKSet != null && sizeKSet.isNormal() && maxAppend == 0L) {
            writeReturnDst(outEnv, retALoc, dstPtrKSet,
                    dstPtrKSet.getProvenance(), dstPtrKSet.getTaints(), builder);
            return builder.build();
        }

        ProvenanceSet mergedProv = dstPtrKSet.getProvenance().union(srcProv);
        if (!dstPtrKSet.isNormal()) {
            long newTaints = dstPtrKSet.getTaints() | srcTaints;
            dstPtrKSet = dstPtrKSet.setTaints(newTaints).addProvenance(mergedProv);
            for (ALoc dstALoc : getParamALocs(callFunc, 0, outEnv, runCtx)) {
                writeALoc(outEnv, dstALoc, dstPtrKSet, true, builder);
            }
            clobberUncertainWrite(outEnv, dstPtrKSet, mergedProv, context, runCtx, builder);
        } else {
            boolean multi = !dstPtrKSet.isSingleton();
            int writeExtent = (bounded && maxAppend > 0L) ? (int) maxAppend : 1;
            for (AbsVal ptr : dstPtrKSet) {
                if (ptr.isBigVal() || (ptr.getRegion().isGlobal() && ptr.getValue() == 0L)) {
                    continue;
                }
                recordPointerAccessExtent(builder, outEnv, ptr, writeExtent, true, multi);
                Utils.taintBuf(outEnv, ptr, srcTaints, true);
            }
        }
        writeReturnDst(outEnv, retALoc, dstPtrKSet, mergedProv, srcTaints | dstPtrKSet.getTaints(), builder);
        return builder.build();
    }
}
