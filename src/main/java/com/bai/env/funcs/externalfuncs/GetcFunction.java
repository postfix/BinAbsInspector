package com.bai.env.funcs.externalfuncs;

import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import java.util.Set;

/**
 * {@code int getc(FILE *stream)}.
 */
public class GetcFunction extends InputFunctionBase {

    private static final Set<String> staticSymbols = Set.of("getc");

    public static Set<String> getStaticSymbols() {
        return staticSymbols;
    }

    public GetcFunction() {
        super(staticSymbols);
        addDefaultPointerParam("stream");
        setReturnInt();
        setReturnNewTaint(true);
        setMetadata(ModelMetadata.builder("getc")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.READS_MEMORY)
                .summary("Reads a character from stream and returns tainted int")
                .build());
    }
}
