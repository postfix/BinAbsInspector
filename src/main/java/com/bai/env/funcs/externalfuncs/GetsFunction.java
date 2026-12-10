package com.bai.env.funcs.externalfuncs;

import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import java.util.Set;

/**
 * {@code char *gets(char *str)}.
 */
public class GetsFunction extends InputFunctionBase {

    private static final Set<String> staticSymbols = Set.of("gets");

    public static Set<String> getStaticSymbols() {
        return staticSymbols;
    }

    public GetsFunction() {
        super(staticSymbols);
        addDefaultPointerParam("s");
        setTaintedBufParamIndex(0);
        setReturnPointer();
        setReturnNewTaint(false);
        setMetadata(ModelMetadata.builder("gets")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.WRITES_MEMORY)
                .modeledBufferApi(true)
                .summary("Reads unbounded line from stdin into s")
                .build());
    }
}
