package com.bai.env.funcs.externalfuncs;

import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import java.util.Set;

/**
 * {@code char *fgets(char *s, int size, FILE *stream)}.
 */
public class FgetsFunction extends InputFunctionBase {

    private static final Set<String> staticSymbols = Set.of("fgets");

    public static Set<String> getStaticSymbols() {
        return staticSymbols;
    }

    public FgetsFunction() {
        super(staticSymbols);
        addDefaultPointerParam("s");
        addDefaultIntParam("size");
        addDefaultPointerParam("stream");
        setTaintedBufParamIndex(0);
        setSizeParamIndex(1);
        setReturnPointer();
        setReturnNewTaint(false);
        setMetadata(ModelMetadata.builder("fgets")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.WRITES_MEMORY)
                .modeledBufferApi(true)
                .summary("Reads bounded string into s from stream")
                .build());
    }
}
