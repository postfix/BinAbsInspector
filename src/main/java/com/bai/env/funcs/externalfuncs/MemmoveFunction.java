package com.bai.env.funcs.externalfuncs;

import com.bai.env.AbsEnv;
import com.bai.env.Context;
import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.solver.ReadOnlyRunContext;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import java.util.Set;

/**
 * {@code void *memmove(void *dest, const void *src, size_t n)}.
 * Reads a pre-call byte snapshot of {@code src} before writing {@code dest}, safely modeling
 * both forward and backward overlapping memory regions while preserving embedded NULs.
 */
public class MemmoveFunction extends ExternalFunctionBase {

    private static final Set<String> staticSymbols = Set.of("memmove");

    public MemmoveFunction() {
        super(staticSymbols);
        addDefaultPointerParam("dest");
        addDefaultPointerParam("src");
        addDefaultSizeTParam("n");
        setReturnPointer();
        setMetadata(ModelMetadata.builder("memmove")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.WRITES_MEMORY)
                .modeledBufferApi(true)
                .summary("Overlap-safe raw byte copy from src to dest returning dest")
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
        return evaluateRawBlockCopy(pcode, preEnv, context, calleeFunc, runCtx);
    }

    @Override
    public void invoke(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, Context context, Function calleeFunc) {
        invokeViaEvaluate(pcode, inOutEnv, tmpEnv, context, calleeFunc);
    }
}
