package com.bai.env.funcs.externalfuncs;

import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import java.util.Set;

/**
 * {@code int fprintf(FILE *stream, const char *format, ...)}.
 */
public class FprintfFunction extends VarArgsFunctionBase {

    private static final Set<String> staticSymbols = Set.of("fprintf");

    public FprintfFunction() {
        super(staticSymbols);
        addDefaultPointerParam("stream");
        addDefaultPointerParam("format");
        setReturnInt();
        setFormatStringParamIndex(1);
        setMetadata(ModelMetadata.builder("fprintf")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.READS_MEMORY)
                .summary("Formats stream output from format string")
                .build());
    }
}
