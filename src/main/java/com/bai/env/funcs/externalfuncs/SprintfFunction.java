package com.bai.env.funcs.externalfuncs;

import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import java.util.Set;

/**
 * {@code int sprintf(char *str, const char *format, ...)}.
 */
public class SprintfFunction extends VarArgsFunctionBase {

    private static final Set<String> staticSymbols = Set.of("sprintf");

    public SprintfFunction() {
        super(staticSymbols);
        addDefaultPointerParam("str");
        addDefaultPointerParam("format");
        setReturnInt();
        setFormatStringParamIndex(1);
        setMetadata(ModelMetadata.builder("sprintf")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.WRITES_MEMORY)
                .modeledBufferApi(true)
                .summary("Formats string into str")
                .build());
    }
}
