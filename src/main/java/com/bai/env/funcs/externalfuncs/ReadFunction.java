package com.bai.env.funcs.externalfuncs;

import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import java.util.Set;

/**
 * {@code ssize_t read(int fd, void *buf, size_t count)}.
 */
public class ReadFunction extends InputFunctionBase {

    private static final Set<String> staticSymbols = Set.of("read", "_read");

    public static Set<String> getStaticSymbols() {
        return staticSymbols;
    }

    public ReadFunction() {
        super(staticSymbols);
        addDefaultIntParam("fd");
        addDefaultPointerParam("buf");
        addDefaultSizeTParam("count");
        setTaintedBufParamIndex(1);
        setSizeParamIndex(2);
        setReturnSignedSizeT();
        setReturnNewTaint(true);
        setMetadata(ModelMetadata.builder("read")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.WRITES_MEMORY)
                .modeledBufferApi(true)
                .summary("Reads up to count bytes into buf and returns tainted ssize_t")
                .build());
    }
}
