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
 * Model for side-effect-free comparisons/queries returning {@code TOP} integer results
 * ({@code strncmp}, {@code strcmp}, {@code strcasecmp}, {@code setitimer}).
 */
public class TopResultFunction extends ExternalFunctionBase {

    private static final Set<String> staticSymbols = Set.of("strncmp", "strcmp", "strcasecmp", "setitimer");

    public TopResultFunction() {
        super(staticSymbols);
        setReturnInt();
        setMetadata(ModelMetadata.builder("strncmp")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.READS_MEMORY)
                .summary("Conservative TOP integer return for comparison/timer calls")
                .build());
    }

    @Override
    public void defineDefaultSignature(Function callFunction) {
        // Intentional no-op: covers multiple signatures across strcmp/strncmp/strcasecmp/setitimer.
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
        if (retALoc != null) {
            writeALoc(outEnv, retALoc, KSet.getTop(), true, builder);
        }
        return builder.build();
    }
}
