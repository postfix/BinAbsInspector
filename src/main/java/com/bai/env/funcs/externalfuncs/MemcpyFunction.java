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
 * {@code void *memcpy(void *dest, const void *src, size_t n)}.
 * Performs raw byte-span copy preserving embedded NULs and returns {@code dest}.
 */
public class MemcpyFunction extends ExternalFunctionBase {

    private static final Set<String> staticSymbols = Set.of("memcpy");

    public MemcpyFunction() {
        super(staticSymbols);
        addDefaultPointerParam("dest");
        addDefaultPointerParam("src");
        addDefaultSizeTParam("n");
        setReturnPointer();
        setMetadata(ModelMetadata.builder("memcpy")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.WRITES_MEMORY)
                .modeledBufferApi(true)
                .summary("Raw byte-span copy from src to dest returning dest")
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
}
