package com.bai.env.funcs.externalfuncs;

import static com.bai.util.Utils.getAddress;

import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.TaintMap;
import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.solver.ReadOnlyRunContext;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import java.util.Set;

/**
 * {@code char *getenv(const char *name)}.
 */
public class GetenvFunction extends ExternalFunctionBase {

    private static final Set<String> staticSymbols = Set.of("getenv");

    public GetenvFunction() {
        super(staticSymbols);
        addDefaultPointerParam("name");
        setReturnPointer();
        setMetadata(ModelMetadata.builder("getenv")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.READS_MEMORY)
                .summary("Reads environment variable returning tainted TOP pointer or NULL")
                .build());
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
        if (retALoc == null) {
            return builder.build();
        }
        KSet namePtrKSet = readParam(callFunc, 0, preEnv, runCtx, builder);
        recordPointerKSetAccessExtents(builder, outEnv, namePtrKSet, 1, false);

        Address callAddress = getAddress(pcode);
        ProvenanceSet taintProv = TaintMap.getProvenance(callAddress, context, callFunc);
        long taints = TaintMap.getTaints(callAddress, context, callFunc);
        KSet retVal = KSet.getTop(taintProv);
        if (taints != 0L) {
            retVal = retVal.setTaints(taints).addProvenance(taintProv);
        }
        writeALoc(outEnv, retALoc, retVal, true, builder);
        return builder.build();
    }
}
