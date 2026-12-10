package com.bai.env.funcs.externalfuncs;

import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import java.util.Set;

/**
 * {@code int fgetc(FILE *stream)}.
 */
public class FgetcFunction extends InputFunctionBase {

    private static final Set<String> staticSymbols = Set.of("fgetc");

    public static Set<String> getStaticSymbols() {
        return staticSymbols;
    }

    public FgetcFunction() {
        super(staticSymbols);
        addDefaultPointerParam("stream");
        setReturnInt();
        setReturnNewTaint(true);
        setMetadata(ModelMetadata.builder("fgetc")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.READS_MEMORY)
                .summary("Reads a character from stream and returns tainted int")
                .build());
    }
}
