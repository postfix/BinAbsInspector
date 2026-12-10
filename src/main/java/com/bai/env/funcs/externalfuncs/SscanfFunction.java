package com.bai.env.funcs.externalfuncs;

import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import java.util.Set;

/**
 * {@code int sscanf(const char *s, const char *format, ...)}.
 */
public class SscanfFunction extends InputVarArgsFunctionBase {

    private static final Set<String> staticSymbols = Set.of("sscanf", "__isoc99_sscanf");

    public static Set<String> getStaticSymbols() {
        return staticSymbols;
    }

    public SscanfFunction() {
        super(staticSymbols);
        addDefaultPointerParam("s");
        addDefaultPointerParam("format");
        setReturnInt();
        setFormatStringParamIndex(1);
        setMetadata(ModelMetadata.builder("sscanf")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.WRITES_MEMORY)
                .modeledBufferApi(true)
                .summary("Reads formatted input from string buffer s into vararg pointers")
                .build());
    }
}
