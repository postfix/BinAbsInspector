package com.bai.env.funcs.externalfuncs;

import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import java.util.Set;

/**
 * {@code int scanf(const char *format, ...)}.
 */
public class ScanfFunction extends InputVarArgsFunctionBase {

    private static final Set<String> staticSymbols = Set.of("scanf", "__isoc99_scanf");

    public static Set<String> getStaticSymbols() {
        return staticSymbols;
    }

    public ScanfFunction() {
        super(staticSymbols);
        addDefaultPointerParam("format");
        setReturnInt();
        setFormatStringParamIndex(0);
        setMetadata(ModelMetadata.builder("scanf")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.WRITES_MEMORY)
                .modeledBufferApi(true)
                .summary("Reads formatted input from stdin into vararg pointers")
                .build());
    }
}
