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
 * {@code int atoi(const char *nptr)}, {@code long atol(const char *nptr)},
 * {@code long long atoll(const char *nptr)}, {@code long long atoq(const char *nptr)}.
 */
public class AtoiFunction extends ExternalFunctionBase {

    private static final Set<String> staticSymbols = Set.of("atoi", "atol", "atoll", "atoq");

    public AtoiFunction() {
        super(staticSymbols);
        addDefaultPointerParam("str");
        setReturnInt();
        setMetadata(ModelMetadata.builder("atoi")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.READS_MEMORY)
                .summary("Parses integer from string returning TOP with source provenance/taints")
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
        KSet ptrKSet = readParam(callFunc, 0, preEnv, runCtx, builder);
        ProvenanceSet mergedProv = ptrKSet.getProvenance();
        long taints = ptrKSet.getTaints();

        if (!ptrKSet.isNormal()) {
            KSet topRet = KSet.getTop(mergedProv);
            if (taints != 0L) {
                topRet = topRet.setTaints(taints).addProvenance(mergedProv);
            }
            writeALoc(outEnv, retALoc, topRet, true, builder);
            return builder.build();
        }

        boolean multi = !ptrKSet.isSingleton();
        for (AbsVal ptr : ptrKSet) {
            if (ptr.isBigVal() || (ptr.getRegion().isGlobal() && ptr.getValue() == 0L)) {
                continue;
            }
            StringSnapshot snap = snapshotNullTerminated(
                    preEnv, ptr, StringUtils.MAX_LEN, runCtx, builder);
            mergedProv = mergedProv.union(snap.provenance());
            taints |= snap.taints();
            recordPointerAccessExtent(builder, outEnv, ptr, Math.max(1, snap.bytesWithNul()), false, multi);
        }

        KSet topRet = KSet.getTop(mergedProv);
        if (taints != 0L) {
            topRet = topRet.setTaints(taints).addProvenance(mergedProv);
        }
        writeALoc(outEnv, retALoc, topRet, true, builder);
        return builder.build();
    }
}
