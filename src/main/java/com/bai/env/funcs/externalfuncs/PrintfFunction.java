package com.bai.env.funcs.externalfuncs;

import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import java.util.Set;

/**
 * {@code int printf(const char *format, ...)}.
 */
public class PrintfFunction extends VarArgsFunctionBase {

    private static final Set<String> staticSymbols = Set.of("printf");

    public static Set<String> getStaticNames() {
        return staticSymbols;
    }

    public PrintfFunction() {
        super(staticSymbols);
        addDefaultPointerParam("format");
        setReturnInt();
        setFormatStringParamIndex(0);
        setMetadata(ModelMetadata.builder("printf")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.READS_MEMORY)
                .summary("Formats stdout output from format string")
                .build());
    }
}
