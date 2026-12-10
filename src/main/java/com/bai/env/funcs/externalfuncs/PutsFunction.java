package com.bai.env.funcs.externalfuncs;

import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.solver.ReadOnlyRunContext;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import java.util.Set;

/**
 * {@code int puts(const char *str)}.
 */
public class PutsFunction extends ExternalFunctionBase {

    private static final Set<String> staticSymbols = Set.of("puts");

    public PutsFunction() {
        super(staticSymbols);
        addDefaultPointerParam("puts");
        setReturnInt();
        setMetadata(ModelMetadata.builder("puts")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.READS_MEMORY)
                .summary("Outputs string to stdout and returns TOP integer")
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

        KSet strPtr = readParam(callFunc, 0, preEnv, runCtx, builder);
        recordPointerKSetAccessExtents(builder, outEnv, strPtr, 1, false);

        ALoc retALoc = getModelReturnALoc(callFunc, false, runCtx);
        if (retALoc != null) {
            writeALoc(outEnv, retALoc, KSet.getTop(), true, builder);
        }
        return builder.build();
    }
}
