package com.bai.env.funcs.externalfuncs;

import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import java.util.Set;

/**
 * {@code int snprintf(char *str, size_t size, const char *format, ...)}.
 */
public class SnprintfFunction extends VarArgsFunctionBase {

    private static final Set<String> staticSymbols = Set.of("snprintf");

    public static Set<String> getStaticSymbols() {
        return staticSymbols;
    }

    public SnprintfFunction() {
        super(staticSymbols);
        addDefaultPointerParam("str");
        addDefaultSizeTParam("size");
        addDefaultPointerParam("format");
        setReturnInt();
        setFormatStringParamIndex(2);
        setMetadata(ModelMetadata.builder("snprintf")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.WRITES_MEMORY)
                .modeledBufferApi(true)
                .summary("Formats bounded string into str")
                .build());
    }
}
